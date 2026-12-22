"""SQLite event archiving tests with genuine JSONL files, no network activity."""
import json
from contextlib import closing
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dedektifx_event_store import configured_archive, import_alerts, open_store, recent_alerts


class EventArchiveTests(unittest.TestCase):
    def test_idempotent_persistent_store(self):
        item = {"source": "suricata", "timestamp": "2026-12-21T09:00:00",
                "src_ip": "192.0.2.10", "dest_ip": "198.51.100.7",
                "signature": "Controlled test alert", "severity": 2}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "archive.sqlite3"
            with closing(open_store(path)) as connection:
                self.assertEqual(import_alerts(connection, [item]), 1)
                self.assertEqual(import_alerts(connection, [item]), 0)
                self.assertEqual(recent_alerts(connection)[0]["signature"], "Controlled test alert")
            with closing(open_store(path)) as connection:
                self.assertEqual(len(recent_alerts(connection)), 1)

    def test_import_real_eve_jsonl(self):
        with tempfile.TemporaryDirectory() as directory:
            logfile = Path(directory) / "eve.json"
            logfile.write_text(json.dumps({
                "event_type": "alert", "timestamp": "2026-12-21T09:00:00",
                "src_ip": "192.0.2.1", "dest_ip": "198.51.100.1",
                "alert": {"signature": "Lab detector signal", "severity": 1}
            }) + "\n", encoding="utf-8")
            with patch.dict("os.environ", {
                "DEDEKTIFX_SURICATA_EVE_PATH": str(logfile),
                "DEDEKTIFX_EVENT_DB_PATH": str(Path(directory) / "alerts.sqlite3"),
            }):
                first = configured_archive()
                second = configured_archive()
            self.assertTrue(first["ok"])
            self.assertTrue(first["persisted"])
            self.assertEqual(first["new_events"], 1)
            self.assertEqual(second["new_events"], 0)
            self.assertEqual(len(second["alerts"]), 1)

    def test_missing_sensor_not_fake_success(self):
        with patch.dict("os.environ", {"DEDEKTIFX_SURICATA_EVE_PATH": "/not/a/file"}):
            status = configured_archive()
        self.assertFalse(status["ok"])

    def test_no_unconfigured_side_effects(self):
        with patch.dict("os.environ", {}, clear=True):
            self.assertFalse(configured_archive()["configured"])


if __name__ == "__main__":
    unittest.main()
