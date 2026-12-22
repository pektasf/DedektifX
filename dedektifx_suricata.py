"""Read-only Suricata EVE JSON adapter for DEDEKTIF X.

Never starts Suricata, captures traffic, executes commands, or modifies network state.
Configure the already-running IDS log with DEDEKTIFX_SURICATA_EVE_PATH.
"""
import json
import os
from collections import deque
from pathlib import Path

MAX_TAIL_BYTES = 2_000_000
MAX_LINE_BYTES = 65_536

def normalize_event(obj):
    """Map documented Suricata EVE alert fields to compact, source-traceable record."""
    if not isinstance(obj, dict) or obj.get("event_type") != "alert":
        return None
    alert = obj.get("alert")
    if not isinstance(alert, dict):
        return None
    return {
        "timestamp": str(obj.get("timestamp") or "")[:64],
        "source": "suricata",
        "src_ip": str(obj.get("src_ip") or "")[:64],
        "dest_ip": str(obj.get("dest_ip") or "")[:64],
        "proto": str(obj.get("proto") or "")[:32],
        "signature": str(alert.get("signature") or "")[:512],
        "signature_id": alert.get("signature_id"),
        "category": str(alert.get("category") or "")[:128],
        "severity": alert.get("severity"),
        "flow_id": obj.get("flow_id"),
    }

def read_eve_alerts(path, *, limit=100):
    """Bounded read of a preconfigured local EVE file; malformed JSON is ignored."""
    if not 1 <= limit <= 500:
        raise ValueError("limit must be 1..500")
    file_path = Path(path)
    with file_path.open("rb") as stream:
        stream.seek(0, os.SEEK_END)
        size = stream.tell()
        offset = max(0, size - MAX_TAIL_BYTES)
        stream.seek(offset)
        if offset:
            stream.readline()  # discard possible partial JSONL line
        tail = stream.read(MAX_TAIL_BYTES)
    results = deque(maxlen=limit)
    for line in tail.splitlines():
        if not line or len(line) > MAX_LINE_BYTES:
            continue
        try:
            event = normalize_event(json.loads(line))
        except (ValueError, UnicodeDecodeError, TypeError):
            continue
        if event:
            results.append(event)
    return list(reversed(results))

def configured_status():
    """Return current external IDS state. No log path is accepted from HTTP clients."""
    configured = os.environ.get("DEDEKTIFX_SURICATA_EVE_PATH", "").strip()
    if not configured:
        return {"ok": True, "configured": False, "source": "suricata", "alerts": []}
    try:
        alerts = read_eve_alerts(configured)
        return {"ok": True, "configured": True, "source": "suricata", "alerts": alerts}
    except (OSError, ValueError) as exc:
        return {"ok": False, "configured": True, "source": "suricata",
                "alerts": [], "error": type(exc).__name__}
