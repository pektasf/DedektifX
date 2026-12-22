"""Persistent, deduplicated Suricata alert archive for DEDEKTIF X.

All database writes are local. Alerts come only from a configured EVE file and
are not executed as commands or embedded as raw HTML.
"""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import json
import os
import sqlite3

from dedektifx_suricata import read_eve_alerts

SCHEMA = """
CREATE TABLE IF NOT EXISTS suricata_alerts (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dest_ip TEXT NOT NULL,
    signature TEXT NOT NULL,
    severity INTEGER,
    event_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_suricata_timestamp ON suricata_alerts(timestamp DESC);
"""


def open_store(path):
    filename = Path(path)
    filename.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(filename, timeout=5.0)
    connection.execute("PRAGMA busy_timeout=5000")
    connection.execute("PRAGMA journal_mode=WAL")
    connection.executescript(SCHEMA)
    return connection


def import_alerts(connection, alerts):
    """Store only normalized Suricata alerts. Duplicate imports are idempotent."""
    count = 0
    for alert in alerts:
        if not isinstance(alert, dict) or alert.get("source") != "suricata":
            continue
        raw = json.dumps(alert, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        event_id = sha256(raw.encode("utf-8")).hexdigest()
        severity = alert.get("severity")
        try:
            severity = int(severity) if severity is not None else None
        except (ValueError, TypeError):
            severity = None
        cursor = connection.execute(
            "INSERT OR IGNORE INTO suricata_alerts "
            "(event_id, timestamp, src_ip, dest_ip, signature, severity, event_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (event_id, str(alert.get("timestamp", "")), str(alert.get("src_ip", "")),
             str(alert.get("dest_ip", "")), str(alert.get("signature", "")), severity, raw)
        )
        count += cursor.rowcount
    connection.commit()
    return count


def recent_alerts(connection, limit=100):
    if not 1 <= limit <= 500:
        raise ValueError("limit out of bounds")
    rows = connection.execute(
        "SELECT event_json FROM suricata_alerts ORDER BY timestamp DESC, event_id DESC LIMIT ?",
        (limit,)
    ).fetchall()
    return [json.loads(row[0]) for row in rows]


def configured_archive():
    """Resync latest sensor alerts and return last records from local SQLite."""
    log_path = os.environ.get("DEDEKTIFX_SURICATA_EVE_PATH", "").strip()
    db_path = os.environ.get("DEDEKTIFX_EVENT_DB_PATH", "logs/security_events.sqlite3").strip()
    if not log_path:
        return {"ok": True, "configured": False, "alerts": [], "persisted": False}
    try:
        incoming = read_eve_alerts(log_path, limit=500)
        with closing(open_store(db_path)) as connection:
            imported = import_alerts(connection, incoming)
            recent = recent_alerts(connection, 100)
        return {"ok": True, "configured": True, "persisted": True,
                "new_events": imported, "alerts": recent}
    except (OSError, ValueError, sqlite3.Error) as error:
        return {"ok": False, "configured": True, "persisted": False,
                "alerts": [], "error": type(error).__name__}
