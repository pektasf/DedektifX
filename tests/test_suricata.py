"""External IDS adapter contract tests; no live traffic or injected packets."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from dedektifx_suricata import configured_status, normalize_event, read_eve_alerts


class SuricataTests(unittest.TestCase):
    def test_normalize_alert(self):
        item = normalize_event({"event_type": "alert", "src_ip": "192.0.2.5",
                                "dest_ip": "192.0.2.9", "alert": {"signature": "Demo",
                                "severity": 2, "signature_id": 1001}})
        self.assertEqual(item["source"], "suricata")
        self.assertEqual(item["signature"], "Demo")

    def test_non_alert_ignored(self):
        self.assertIsNone(normalize_event({"event_type": "dns", "dns": {}}))

    def test_invalid_and_bounded_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "eve.json"
            with path.open("w", encoding="utf-8") as stream:
                stream.write("not-json\n")
                for n in range(4):
                    stream.write(json.dumps({"event_type": "alert", "timestamp": str(n),
                                             "alert": {"signature": "test"}}) + "\n")
            result = read_eve_alerts(path, limit=2)
            self.assertEqual(len(result), 2)
            self.assertEqual(result[0]["timestamp"], "3")
            with self.assertRaises(ValueError):
                read_eve_alerts(path, limit=501)

    def test_unconfigured_and_missing_file(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(configured_status()["configured"])
        with patch.dict(os.environ, {"DEDEKTIFX_SURICATA_EVE_PATH": "/missing/eve.json"}):
            status = configured_status()
            self.assertFalse(status["ok"])
            self.assertEqual(status["error"], "FileNotFoundError")


if __name__ == "__main__":
    unittest.main()
