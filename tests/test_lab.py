"""Run: python -m unittest discover -s tests -v"""
import unittest
from dedektifx_lab import LabEngine, LabEvent
from demo_lab import run_demo


class LabTests(unittest.TestCase):
    def test_no_alert_for_normal_event(self):
        lab = LabEngine()
        self.assertIsNone(lab.ingest(LabEvent(1, "a", "connection_attempt", count=2)))

    def test_detect_and_approve(self):
        lab = LabEngine()
        alert = lab.ingest(LabEvent(1, "b", "connection_attempt", count=12))
        self.assertEqual(alert["severity"], "high")
        self.assertEqual(lab.respond(alert["id"], "isolate")["status"], "denied")
        self.assertNotIn("b", lab.isolated)
        lab.respond(alert["id"], "isolate", approved=True)
        self.assertIn("b", lab.isolated)
        lab.respond(alert["id"], "release", approved=True)
        self.assertNotIn("b", lab.isolated)

    def test_evidence_integrity(self):
        items = run_demo().report()["evidence"]
        self.assertTrue(LabEngine.verify_evidence(items))
        changed = [dict(i) for i in items]
        changed[0]["kind"] = "forged"
        self.assertFalse(LabEngine.verify_evidence(changed))

    def test_deterministic(self):
        self.assertEqual(run_demo().report(), run_demo().report())

    def test_invalid_events(self):
        with self.assertRaises(ValueError):
            LabEvent(-1, "x", "device_join")
        lab = LabEngine()
        lab.ingest(LabEvent(4, "x", "device_join"))
        with self.assertRaises(ValueError):
            lab.ingest(LabEvent(3, "x", "device_join"))

    def test_unknown_alert(self):
        with self.assertRaises(ValueError):
            LabEngine().respond("missing", "isolate", approved=True)


if __name__ == "__main__":
    unittest.main()
