"""No firewall changes occur during tests: subprocess is mocked."""
import subprocess
import unittest
from unittest.mock import Mock
from dedektifx_defense import apply_host_block, inspect_rule, rule_name, valid_target


class DefenseTests(unittest.TestCase):
    def test_private_host_only(self):
        self.assertTrue(valid_target("192.168.1.23"))
        self.assertFalse(valid_target("8.8.8.8"))
        self.assertFalse(valid_target("127.0.0.1"))
        self.assertFalse(valid_target("1.2.3.4; del *"))
        self.assertFalse(valid_target("example.org"))
        with self.assertRaises(ValueError):
            rule_name("192.168.1.2';bad")

    def test_no_approval(self):
        runner = Mock()
        with self.assertRaises(PermissionError):
            apply_host_block("192.168.1.23", "block", runner=runner,
                             approved=False, platform_check=lambda: True)
        runner.assert_not_called()

    def test_requires_elevation(self):
        runner = Mock()
        with self.assertRaises(PermissionError):
            apply_host_block("192.168.1.23", "block", runner=runner,
                             approved=True, platform_check=lambda: False)
        runner.assert_not_called()

    def test_apply_and_verify(self):
        responses = [
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "2\n", ""),
        ]
        runner = Mock(side_effect=responses)
        result = apply_host_block("192.168.1.23", "block", runner=runner,
                                  approved=True, platform_check=lambda: True)
        self.assertTrue(result["verified"])
        self.assertEqual(result["scope"], "local-windows-host")
        self.assertEqual(runner.call_count, 2)
        self.assertFalse(runner.call_args.kwargs["shell"])

    def test_release_verified(self):
        runner = Mock(side_effect=[
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "0\n", ""),
        ])
        result = apply_host_block("192.168.1.23", "release", runner=runner,
                                  approved=True, platform_check=lambda: True)
        self.assertTrue(result["verified"])

    def test_verification_failure(self):
        runner = Mock(side_effect=[
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "1\n", ""),
        ])
        with self.assertRaises(RuntimeError):
            apply_host_block("192.168.1.23", "block", runner=runner,
                             approved=True, platform_check=lambda: True)

    def test_inspect_rule(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, "2\n", ""))
        self.assertTrue(inspect_rule("192.168.1.23", runner=runner)["blocked"])


if __name__ == "__main__":
    unittest.main()
