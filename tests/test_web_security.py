import unittest

from net_monitor import _is_local_web_request, _is_loopback_host


class WebPanelSecurityTests(unittest.TestCase):
    def test_loopback_hosts_are_allowed(self):
        for host in ("localhost", "127.0.0.1", "::1"):
            with self.subTest(host=host):
                self.assertTrue(_is_loopback_host(host))

    def test_non_loopback_hosts_are_rejected(self):
        for host in ("0.0.0.0", "192.168.1.10", "example.com", ""):
            with self.subTest(host=host):
                self.assertFalse(_is_loopback_host(host))

    def test_local_host_without_origin_is_allowed_for_get(self):
        self.assertTrue(_is_local_web_request({"Host": "127.0.0.1:8080"}))

    def test_matching_local_origin_is_allowed(self):
        self.assertTrue(_is_local_web_request({
            "Host": "localhost:8080",
            "Origin": "http://localhost:8080",
        }))

    def test_cross_origin_is_rejected(self):
        self.assertFalse(_is_local_web_request({
            "Host": "127.0.0.1:8080",
            "Origin": "http://attacker.example",
        }))

    def test_non_loopback_host_header_is_rejected(self):
        self.assertFalse(_is_local_web_request({
            "Host": "192.168.1.10:8080",
            "Origin": "http://192.168.1.10:8080",
        }))


if __name__ == "__main__":
    unittest.main()
