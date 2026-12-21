"""Read-only offline PCAP summary (classic .pcap, Ethernet / IPv4).

No packets are sent, no capture interfaces are opened, and no application
payloads or credentials are exported. PCAPNG is not yet supported here.
"""
from collections import Counter
from pathlib import Path
import ipaddress
import struct

MAX_FILE_BYTES = 25 * 1024 * 1024
MAX_PACKETS = 100_000
MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
         b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
         b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
         b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000)}

def summarize_pcap(path):
    p = Path(path)
    if p.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("PCAP file exceeds 25 MiB analysis limit")
    total = 0
    truncated = 0
    protocols = Counter()
    endpoints = Counter()
    flows = Counter()
    with p.open("rb") as stream:
        header = stream.read(24)
        if len(header) != 24 or header[:4] not in MAGIC:
            raise ValueError("Not a supported classic PCAP file")
        endian, _ = MAGIC[header[:4]]
        _, _, _, _, _, linktype = struct.unpack(endian + "HHIIII", header[4:])
        if linktype != 1:
            raise ValueError("Only Ethernet PCAP is currently supported")
        while total < MAX_PACKETS:
            h = stream.read(16)
            if not h:
                break
            if len(h) != 16:
                truncated += 1
                break
            _, _, included, _ = struct.unpack(endian + "IIII", h)
            if included > 65535:
                raise ValueError("Invalid PCAP record length")
            packet = stream.read(included)
            if len(packet) != included:
                truncated += 1
                break
            total += 1
            if len(packet) < 14:
                truncated += 1
                continue
            ethertype = struct.unpack("!H", packet[12:14])[0]
            offset = 14
            if ethertype == 0x8100 and len(packet) >= 18:
                ethertype = struct.unpack("!H", packet[16:18])[0]
                offset = 18
            if ethertype != 0x0800 or len(packet) < offset + 20:
                protocols["other-ethernet"] += 1
                continue
            ipv4 = packet[offset:]
            if ipv4[0] >> 4 != 4:
                truncated += 1
                continue
            ihl = (ipv4[0] & 15) * 4
            if ihl < 20 or len(ipv4) < ihl:
                truncated += 1
                continue
            proto = ipv4[9]
            src = str(ipaddress.IPv4Address(ipv4[12:16]))
            dest = str(ipaddress.IPv4Address(ipv4[16:20]))
            name = {6:"TCP", 17:"UDP", 1:"ICMP"}.get(proto, "IP-other")
            protocols[name] += 1
            endpoints[src] += 1
            endpoints[dest] += 1
            # Do not read transport payload, DNS names, URLs or TLS contents.
            # Report aggregate pairs rather than a full captured packet stream.
            flows[(src, dest, name)] += 1
    return {
        "source": "offline-pcap", "packets": total,
        "incomplete_records": truncated, "protocol_counts": dict(protocols),
        "top_endpoints": [{"ip": ip, "packet_appearances": n}
                          for ip, n in endpoints.most_common(20)],
        "top_flows": [{"src": s, "dest": d, "protocol": pr, "packets": n}
                      for (s, d, pr), n in flows.most_common(20)],
        "payload_recorded": False, "limited_to": MAX_PACKETS,
    }


def configured_status():
    """Analyze an operator-configured local PCAP, never an arbitrary HTTP path."""
    import os
    path = os.environ.get("DEDEKTIFX_PCAP_PATH", "").strip()
    if not path:
        return {"ok": True, "configured": False, "source": "offline-pcap", "summary": None}
    try:
        summary = summarize_pcap(path)
        return {"ok": True, "configured": True, "source": "offline-pcap", "summary": summary}
    except (OSError, ValueError, struct.error) as exc:
        return {"ok": False, "configured": True, "source": "offline-pcap",
                "summary": None, "error": type(exc).__name__}
