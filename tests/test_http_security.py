"""HTTP security policy tests. No network sockets are opened."""
import unittest
from dedektifx_http_security import (
    MAX_JSON_BYTES, is_loopback_bind, request_denial, valid_local_host_header
)

BASE = {"Host": "127.0.0.1:8080", "Content-Length": "2",
        "Content-Type": "application/json"}


class HttpSecurityTests(unittest.TestCase):
    def test_loopback_only_binding(self):
        self.assertTrue(is_loopback_bind("127.0.0.1"))
        self.assertTrue(is_loopback_bind("::1"))
        self.assertFalse(is_loopback_bind("0.0.0.0"))
        self.assertFalse(is_loopback_bind("192.168.1.2"))

    def test_local_host_validation(self):
        for name in ("127.0.0.1:8080", "localhost:8080", "[::1]:8080"):
            self.assertTrue(valid_local_host_header(name))
        for name in ("attacker.test:8080", "127.0.0.1.attacker.test", "127.0.0.1@attacker.test"):
            self.assertFalse(valid_local_host_header(name))

    def test_valid_same_origin_json(self):
        headers = dict(BASE, Origin="http://127.0.0.1:8080", **{"Sec-Fetch-Site": "same-origin"})
        self.assertIsNone(request_denial("POST", headers))

    def test_cross_site_and_dns_rebinding(self):
        bad = [
            dict(BASE, Origin="http://example.org"),
            dict(BASE, **{"Sec-Fetch-Site": "cross-site"}),
            dict(BASE, Host="example.org"),
            dict(BASE, Host="localhost.evil.test"),
        ]
        for headers in bad:
            with self.subTest(headers=headers):
                self.assertEqual(request_denial("POST", headers)[0], 403)

    def test_body_size_and_content_type(self):
        self.assertEqual(request_denial("POST", dict(BASE, **{"Content-Length": str(MAX_JSON_BYTES+1)}))[0], 413)
        self.assertEqual(request_denial("POST", dict(BASE, **{"Content-Type": "text/plain"}))[0], 415)
        self.assertEqual(request_denial("POST", {"Host": "127.0.0.1:8080"})[0], 411)
        self.assertIsNone(request_denial("POST", {"Host": "127.0.0.1:8080", "Content-Length": "0"}))

    def test_remote_client_denied_even_for_get(self):
        self.assertEqual(request_denial("GET", {"Host": "localhost:8080"}, client_ip="192.0.2.20")[0], 403)


if __name__ == "__main__":
    unittest.main()
