"""OWASP ZAP report parser tests."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from dedektifx_zap import configured_status, parse_zap_report, read_zap_report


class ZapTests(unittest.TestCase):
    def test_zap_alerts(self):
        data = {"site": [{"@name": "https://example.test", "alerts": [
            {"pluginid": "10021", "alert": "X-Content-Type-Options missing",
             "riskcode": "1", "confidence": "2", "instances": [{"uri": "/"}]}]}]}
        x = parse_zap_report(data)
        self.assertEqual(x[0]["source"], "zap")
        self.assertEqual(x[0]["plugin_id"], "10021")
        self.assertEqual(x[0]["instances"], 1)

    def test_invalid_report(self):
        with self.assertRaises(ValueError):
            parse_zap_report([])

    def test_import_from_disk(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "report.json"
            path.write_text(json.dumps({"site":[{"@name":"demo","alerts":[]}]}), encoding="utf-8")
            self.assertEqual(read_zap_report(path), [])

    def test_config_is_not_web_controlled(self):
        with patch.dict("os.environ", {}, clear=True):
            self.assertFalse(configured_status()["configured"])
        with patch.dict("os.environ", {"DEDEKTIFX_ZAP_REPORT_PATH":"/missing/zap.json"}):
            self.assertEqual(configured_status()["error"], "FileNotFoundError")


if __name__ == "__main__":
    unittest.main()
