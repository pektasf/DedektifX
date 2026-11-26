#!/usr/bin/env python3
"""
netguard_discovery.py - NetGuard SOC v5.4 Keşif, Kimlik ve Derin Analiz Modülü
"""
import ipaddress
import re
import shutil
import socket
import ssl
import struct
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Optional

import psutil

try:
    from mac_vendor_lookup import MacLookup
    _MAC = MacLookup()
except Exception:
    _MAC = None

PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 554, 631, 1433, 3306, 3389, 5000, 5900, 8008, 8009, 8080, 8443, 9100, 62078]

PORT_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP Web", 110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS Web", 445: "SMB Paylaşım", 554: "RTSP Kamera", 631: "IPP Yazıcı",
    1433: "MSSQL", 3306: "MySQL", 3389: "Uzak Masaüstü (RDP)", 5000: "UPnP / Web",
    5900: "VNC Ekran", 8008: "Chromecast", 8009: "Cast Servisi", 8080: "HTTP Proxy/Panel",
    8443: "HTTPS Alt", 9100: "Ağ Yazıcısı", 62078: "Apple iPhone Sync"
}

VENDOR_HINTS = [
    ("apple", "Apple (iPhone/Mac)"),
    ("samsung", "Samsung (Telefon/TV)"),
    ("xiaomi", "Xiaomi (Telefon/IoT)"),
    ("huawei", "Huawei (Telefon/Modem)"),
    ("oppo", "Android Telefon"), ("vivo", "Android Telefon"),
    ("oneplus", "Android Telefon"),
    ("tp-link", "TP-Link (Router/IoT)"),
    ("ruijie", "Ruijie Ağ Cihazı"),
    ("zyxel", "Ağ Cihazı"), ("zte", "Ağ Cihazı"), ("ubiquiti", "Ağ Cihazı"),
    ("mikrotik", "Ağ Cihazı"), ("netgear", "Ağ Cihazı"),
    ("d-link", "Ağ Cihazı"), ("arcadyan", "Ağ Cihazı"),
    ("sagemcom", "Ağ Cihazı"), ("technicolor", "Ağ Cihazı"),
    ("espressif", "IoT Cihaz (ESP)"), ("tuya", "Akıllı Ev (Tuya)"),
    ("raspberry", "Raspberry Pi"),
    ("intel", "Bilgisayar (Intel)"), ("realtek", "Bilgisayar/Ethernet"),
    ("liteon", "Bilgisayar/Wi-Fi Kartı"), ("azurewave", "Bilgisayar/Wi-Fi Kartı"),
    ("cloud network", "Bilgisayar/Ağ Kartı"), ("wnc", "Ağ Modülü"),
    ("microsoft", "Microsoft (PC/Xbox)"),
    ("sony", "Sony (TV/PlayStation)"), ("nintendo", "Oyun Konsolu"),
    ("lg elec", "LG (TV/Telefon)"),
    ("hewlett", "HP (Yazıcı/PC)"), ("canon", "Yazıcı"),
    ("epson", "Yazıcı"), ("brother", "Yazıcı"),
    ("google", "Google (Chromecast/Nest)"),
    ("amazon", "Amazon (Echo/Fire TV)"),
    ("hikvision", "IP Kamera"), ("dahua", "IP Kamera"),
]


class DiscoveryEngine:
    """Bağlantılı keşif, port/banner ve pasif kimlik motoru."""

    def __init__(self, host_mod):
        self.m = host_mod

    def vendor_of(self, mac):
        if not _MAC:
            return "Bilinmiyor"
        try:
            return _MAC.lookup(mac.replace("-", ":"))
        except Exception:
            return "Bilinmiyor"

    def hostname_of(self, ip):
        try:
            h = socket.gethostbyaddr(ip)[0].split(".")[0]
            if h and h != ip:
                return h
        except Exception:
            pass
        if self.m.IS_WIN:
            out = self.m.run(["nbtstat", "-A", ip], timeout=1.5)
            m = re.search(r"^\s*([A-Za-z0-9_-]+)\s+<00>\s+UNIQUE", out, re.M)
            if m:
                return m.group(1)
        return ""

    def get_http_title(self, ip, ports):
        for p in (80, 8080):
            if p in ports:
                try:
                    url = f"http://{ip}:{p}"
                    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                    with urllib.request.urlopen(req, timeout=1.0) as resp:
                        html = resp.read(4096).decode("utf-8", errors="ignore")
                        m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
                        if m:
                            title = re.sub(r"\s+", " ", m.group(1)).strip()
                            if title and len(title) < 60:
                                return title
                except Exception:
                    pass
        return ""

    def open_ports(self, ip):
        found = []
        for p in PORTS:
            try:
                with socket.create_connection((ip, p), timeout=0.18):
                    found.append(p)
            except OSError:
                pass
        return found

    def guess_type(self, ip, mac, vendor, host, ports, http_title, gateway, own_ip, ttl=None):
        if ip == own_ip:
            return "Bu Bilgisayar (Admin)"
        if ip == gateway:
            return "Modem / Gateway"
        if http_title:
            return f"Web ({http_title})"
        if 554 in ports:
            return "IP Kamera"
        if 9100 in ports or 631 in ports:
            return "Yazıcı"
        if 8008 in ports or 8009 in ports:
            return "Chromecast / Smart TV"
        v = (vendor or "").lower()
        for key, label in VENDOR_HINTS:
            if key in v:
                return label
        if 445 in ports or 3389 in ports:
            return "Windows Bilgisayar"
        try:
            if int(mac[1], 16) & 2:
                return "Mobil Cihaz (Gizli MAC)"
        except (ValueError, IndexError):
            pass
        return "Bilinmiyor"
