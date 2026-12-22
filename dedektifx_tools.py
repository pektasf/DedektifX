"""Curated security test ecosystem registry used by the DEDEKTIF X dashboard.

Read-only metadata; does not download, install, execute or invoke external tools.
"""
from copy import deepcopy

TOOLS = (
    {
        "id": "nmap", "name": "Nmap", "category": "network-assessment",
        "url": "https://github.com/nmap/nmap",
        "mode": "existing-local-tool", "execution": "existing-adapter-only",
        "risk": "medium", "description": "Yetkili ağ varlık ve servis keşfi.",
        "license_note": "Nmap Public Source License; redistribüsyon ayrıca incelenmeli.",
    },
    {
        "id": "atomic-red-team", "name": "Atomic Red Team",
        "category": "adversary-emulation",
        "url": "https://github.com/redcanaryco/atomic-red-team",
        "mode": "reference-only", "execution": "disabled",
        "risk": "high", "description": "MITRE ATT&CK ile eşlenen kontrollü tespit doğrulama senaryoları.",
        "license_note": "Üçüncü taraf test içeriklerinin lisans ve kullanım sınırları ayrı değerlendirilmeli.",
    },
    {
        "id": "caldera", "name": "Apache CALDERA",
        "category": "adversary-emulation",
        "url": "https://github.com/apache/caldera",
        "mode": "reference-only", "execution": "disabled",
        "risk": "high", "description": "İzole laboratuvarda saldırgan davranışı emülasyonu için araştırma.",
        "license_note": "Apache-2.0 çekirdek; eklentilerin lisansları ayrı değerlendirilmeli.",
    },
    {
        "id": "zaproxy", "name": "ZAP",
        "category": "web-security",
        "url": "https://github.com/zaproxy/zaproxy",
        "mode": "reference-only", "execution": "disabled",
        "risk": "medium", "description": "Yönetilen web uygulamaları için güvenlik denetimi.",
        "license_note": "Apache-2.0; eklenti lisansları ayrıca incelenmeli.",
    },
    {
        "id": "wireshark", "name": "Wireshark / TShark",
        "category": "packet-analysis",
        "url": "https://github.com/wireshark/wireshark",
        "mode": "reference-only", "execution": "disabled",
        "risk": "medium", "description": "Kendi ağ trafiğini PCAP/PCAPNG üzerinden çevrimdışı inceleme.",
        "license_note": "GPLv2 veya sonrası; dağıtım kuralları gözden geçirilmeli.",
    },
    {
        "id": "mitmproxy", "name": "mitmproxy",
        "category": "explicit-proxy",
        "url": "https://github.com/mitmproxy/mitmproxy",
        "mode": "reference-only", "execution": "disabled",
        "risk": "high", "description": "Yalnızca kendi istemcilerinde açıkça yapılandırılmış HTTP(S) proxy testleri.",
        "license_note": "Lisans ve bağımlılık dağıtımı değerlendirilmelidir.",
    },
    {
        "id": "kismet", "name": "Kismet",
        "category": "wireless-detection",
        "url": "https://github.com/kismetwireless/kismet",
        "mode": "reference-only", "execution": "disabled",
        "risk": "medium", "description": "Rogue AP ve kablosuz güvenlik olayları için gözlem ve IDS kaynağı.",
        "license_note": "Sistem, donanım desteği ve lisanslar ayrıca incelenmeli.",
    },
    {
        "id": "suricata", "name": "Suricata",
        "category": "intrusion-detection",
        "url": "https://github.com/OISF/suricata",
        "mode": "external-log-adapter", "execution": "read-only",
        "risk": "low", "description": "EVE JSON üzerinden IDS alarm içe aktarımı.",
        "license_note": "Suricata çekirdeği GPLv2; yerel log adaptörü vendor kodu içermez.",
    },
    {
        "id": "zeek", "name": "Zeek",
        "category": "network-telemetry",
        "url": "https://github.com/zeek/zeek",
        "mode": "planned", "execution": "disabled",
        "risk": "low", "description": "Protokol meta verisi ve davranış korelasyonu.",
        "license_note": "BSD lisansı ve paket bileşenleri gözden geçirilmeli.",
    },
)

def catalog():
    """Return a defensive copy, including explicit non-executable statuses."""
    return {"ok": True, "source": "DEDEKTIF X curated registry",
            "execution_available": False, "tools": deepcopy(list(TOOLS))}
