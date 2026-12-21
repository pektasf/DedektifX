"""Safety and parsing regression tests for bounded Nmap integration."""
import subprocess
import unittest
from unittest.mock import patch
from dedektifx_assessment import assess, allowed_target, parse_nmap_xml

SAMPLE = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Example"/></port>
<port protocol="tcp" portid="22"><state state="closed"/></port></ports></host></nmaprun>"""


class AuthorizedAssessmentTests(unittest.TestCase):
    def test_explicit_scope(self):
        self.assertTrue(allowed_target("192.0.2.5", "192.0.2.0/28"))
        self.assertFalse(allowed_target("192.0.2.32", "192.0.2.0/28"))
        self.assertFalse(allowed_target("192.0.2.5", ""))
        self.assertFalse(allowed_target("example.com", "192.0.2.0/28"))
        self.assertFalse(allowed_target("192.0.2.5", "0.0.0.0/0"))
        self.assertFalse(allowed_target("127.0.0.1", "127.0.0.1/32"))

    def test_no_approval_no_execution(self):
        with patch("dedektifx_assessment.subprocess.run") as run:
            with self.assertRaises(PermissionError):
                assess("192.0.2.5", "192.0.2.0/28")
            run.assert_not_called()

    def test_outside_scope_no_execution(self):
        with patch("dedektifx_assessment.subprocess.run") as run:
            with self.assertRaises(PermissionError):
                assess("192.0.2.50", "192.0.2.0/28", approved=True, nmap_bin="nmap")
            run.assert_not_called()

    def test_xml_parsing(self):
        hosts = parse_nmap_xml(SAMPLE)
        self.assertEqual(hosts[0]["open_ports"][0]["port"], 80)
        self.assertEqual(len(hosts[0]["open_ports"]), 1)

    def test_fixed_bounded_arguments(self):
        completed = subprocess.CompletedProcess([], 0, SAMPLE, "")
        with patch("dedektifx_assessment.subprocess.run", return_value=completed) as run:
            result = assess("192.0.2.5", "192.0.2.0/28", approved=True, nmap_bin="nmap")
        argv = run.call_args.args[0]
        self.assertEqual(argv[-1], "192.0.2.5")
        self.assertIn("--host-timeout", argv)
        self.assertTrue(run.call_args.kwargs["shell"] is False)
        self.assertEqual(result["hosts"][0]["status"], "up")


if __name__ == "__main__":
    unittest.main()
