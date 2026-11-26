import platform
import re
import subprocess
import threading
import time
import ipaddress
from datetime import datetime
from typing import Callable, Dict, List, Optional
from scapy.all import ARP, DHCP, DNS, DNSRR, IP, UDP, conf, getmacbyip


class OSAdapter:
    """Windows ve Linux icin ortak Wi-Fi ve ag gecidi arayuzu."""

    @staticmethod
    def get_default_gateway() -> Dict[str, Optional[str]]:
        try:
            gw_ip = conf.route.route("0.0.0.0")[2]
            gw_mac = getmacbyip(gw_ip) if gw_ip else None
            return {"ip": gw_ip, "mac": gw_mac.lower() if gw_mac else None}
        except Exception:
            return {"ip": None, "mac": None}

    @staticmethod
    def scan_wifi_networks() -> List[Dict[str, str]]:
        system = platform.system().lower()
        if system == "windows":
            return OSAdapter._scan_windows()
        elif system == "linux":
            return OSAdapter._scan_linux()
        return []

    @staticmethod
    def _scan_windows() -> List[Dict[str, str]]:
        networks = []
        try:
            out = subprocess.check_output(
                ["netsh", "wlan", "show", "networks", "mode=bssid"],
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=8,
            )
        except Exception:
            return networks

        current_ssid = None
        current_auth = "UNKNOWN"
        current_bssid = None

        for raw_line in out.splitlines():
            line = raw_line.strip()
            if re.match(r"^SSID\s+\d+\s*:", line):
                current_ssid = line.split(":", 1)[1].strip() or "<Hidden>"
                current_auth = "UNKNOWN"
            elif line.startswith("Authentication") or line.startswith("Kimlik"):
                current_auth = line.split(":", 1)[1].strip()
            elif re.match(r"^BSSID\s+\d+\s*:", line):
                current_bssid = line.split(":", 1)[1].strip().lower()
            elif (line.startswith("Signal") or line.startswith("Sinyal")) and current_bssid:
                signal = line.split(":", 1)[1].strip()
                networks.append({
                    "ssid": current_ssid or "<Hidden>",
                    "bssid": current_bssid,
                    "auth": current_auth,
                    "signal": signal,
                })
                current_bssid = None
        return networks

    @staticmethod
    def _scan_linux() -> List[Dict[str, str]]:
        networks = []
        try:
            out = subprocess.check_output(
                ["nmcli", "-t", "-f", "SSID,BSSID,SECURITY,SIGNAL", "dev", "wifi", "list"],
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=8,
            )
        except Exception:
            return networks

        for line in out.splitlines():
            # nmcli BSSID icindeki ':' karakterlerini '\:' olarak kacirir
            parts = re.split(r"(?<!\\):", line)
            if len(parts) >= 4:
                networks.append({
                    "ssid": parts[0] or "<Hidden>",
                    "bssid": parts[1].replace("\\:", ":").lower(),
                    "auth": parts[2] or "Open",
                    "signal": f"{parts[3]}%",
                })
        return networks


class NetGuardIDS:
    """NetGuard SOC pasif savunma ve anomali tespit motoru."""

    def __init__(self, alert_callback: Callable[[dict], None], trusted_dhcp_ips: Optional[List[str]] = None):
        self.alert_callback = alert_callback
        self.gateway = OSAdapter.get_default_gateway()
        self.trusted_dhcp_ips = set(trusted_dhcp_ips or [])
        if self.gateway.get("ip"):
            self.trusted_dhcp_ips.add(self.gateway["ip"])

        # Bilinen Wi-Fi profili: { ssid: { bssid: auth } }
        self.known_wifi: Dict[str, Dict[str, str]] = {}
        self._stop_event = threading.Event()
        self._wifi_thread: Optional[threading.Thread] = None

    def _emit_alert(self, alert_type: str, severity: str, message: str, meta: Optional[dict] = None):
        payload = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "type": alert_type,
            "severity": severity,  # CRITICAL, HIGH, MEDIUM
            "message": message,
            "meta": meta or {},
        }
        self.alert_callback(payload)

    # --- 1. Wi-Fi Evil Twin & Downgrade Izleyici ---
    def start_wifi_monitor(self, interval_sec: int = 15):
        if self._wifi_thread and self._wifi_thread.is_alive():
            return
        self._stop_event.clear()
        self._wifi_thread = threading.Thread(
            target=self._wifi_loop, args=(interval_sec,), daemon=True
        )
        self._wifi_thread.start()

    def stop_wifi_monitor(self):
        self._stop_event.set()

    def _wifi_loop(self, interval_sec: int):
        # Ilk tarama referans (baseline) olarak kaydedilir
        for net in OSAdapter.scan_wifi_networks():
            self.known_wifi.setdefault(net["ssid"], {})[net["bssid"]] = net["auth"]

        while not self._stop_event.is_set():
            time.sleep(interval_sec)
            for net in OSAdapter.scan_wifi_networks():
                ssid, bssid, auth = net["ssid"], net["bssid"], net["auth"]
                if ssid == "<Hidden>":
                    continue

                if ssid in self.known_wifi:
                    known_bssids = self.known_wifi[ssid]
                    if bssid not in known_bssids:
                        existing_auths = set(known_bssids.values())
                        is_downgrade = ("open" in auth.lower() or auth == "--") and any(
                            "wpa" in a.lower() for a in existing_auths
                        )
                        severity = "CRITICAL" if is_downgrade else "HIGH"
                        desc = (
                            f"Sifreleme dusurme (WPA -> Open) tespit edildi! SSID: {ssid}, Yeni BSSID: {bssid}"
                            if is_downgrade
                            else f"Ayni SSID altinda yeni BSSID (Olasi Evil Twin): {ssid} -> {bssid} ({net['signal']})"
                        )
                        self._emit_alert("EVIL_TWIN_SUSPECT", severity, desc, net)
                        known_bssids[bssid] = auth
                else:
                    self.known_wifi[ssid] = {bssid: auth}

    # --- 2. Scapy Paket Bazli IDS (ARP, DHCP, DNS) ---
    def inspect_packet(self, pkt):
        self._check_arp_gateway(pkt)
        self._check_rogue_dhcp(pkt)
        self._check_dns_anomaly(pkt)

    def _check_arp_gateway(self, pkt):
        if not pkt.haslayer(ARP):
            return
        arp = pkt[ARP]
        gw_ip = self.gateway.get("ip")
        gw_mac = self.gateway.get("mac")

        if arp.op == 2 and gw_ip and gw_mac:  # ARP is-at (reply)
            if arp.psrc == gw_ip and arp.hwsrc.lower() != gw_mac:
                self._emit_alert(
                    "ARP_SPOOF_GATEWAY",
                    "CRITICAL",
                    f"Gateway ({gw_ip}) MAC degisimi tespit edildi! Beklenen: {gw_mac}, Gelen: {arp.hwsrc.lower()}",
                    {"gateway_ip": gw_ip, "expected_mac": gw_mac, "rogue_mac": arp.hwsrc.lower()},
                )

    def _check_rogue_dhcp(self, pkt):
        if not (pkt.haslayer(DHCP) and pkt.haslayer(IP) and pkt.haslayer(UDP)):
            return
        src_ip = pkt[IP].src
        for opt in pkt[DHCP].options:
            if isinstance(opt, tuple) and opt[0] == "message-type" and opt[1] == 2:  # 2 = DHCP Offer
                if src_ip not in self.trusted_dhcp_ips:
                    self._emit_alert(
                        "ROGUE_DHCP",
                        "CRITICAL",
                        f"Yetkisiz DHCP Offer tespit edildi! Kaynak IP: {src_ip}",
                        {"rogue_dhcp_ip": src_ip},
                    )

    def _check_dns_anomaly(self, pkt):
        if not (pkt.haslayer(DNS) and pkt[DNS].qr == 1 and pkt.haslayer(DNSRR)):
            return
        try:
            qname = pkt[DNS].qd.qname.decode("utf-8", errors="ignore").rstrip(".")
        except Exception:
            return

        # Yerel alan adlarini haric tut
        if qname.endswith((".local", ".lan", ".home", ".arpa")) or "." not in qname:
            return

        for i in range(pkt[DNS].ancount):
            rr = pkt[DNS].an[i]
            if rr.type == 1:  # A kaydi (IPv4)
                try:
                    ans_ip = ipaddress.ip_address(rr.rdata)
                    if ans_ip.is_private or ans_ip.is_loopback:
                        self._emit_alert(
                            "DNS_LOCAL_REDIRECT",
                            "HIGH",
                            f"Dis alan adi ({qname}) yerel IP'ye ({ans_ip}) yonlendirildi!",
                            {"domain": qname, "resolved_ip": str(ans_ip)},
                        )
                except ValueError:
                    continue