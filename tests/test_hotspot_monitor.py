"""Hotspot monitoring tests: synthetic counters, no packet capture."""
from types import SimpleNamespace
import unittest
from dedektifx_hotspot_monitor import HotspotTrafficMonitor, hotspot_status


def counter(tx, rx):
    return SimpleNamespace(bytes_sent=tx, bytes_recv=rx,
                           packets_sent=7, packets_recv=9)


class HotspotMonitorTests(unittest.TestCase):
    def test_inactive_hotspot_has_no_sample(self):
        calls = []
        mon = HotspotTrafficMonitor(counter_source=lambda: calls.append(1))
        self.assertFalse(mon.sample()["active"])
        self.assertEqual(calls, [])

    def test_real_counter_deltas(self):
        readings = iter([{"Wi-Fi Direct": counter(100, 200)},
                         {"Wi-Fi Direct": counter(145, 250)}])
        moments = iter([10.0, 12.0])
        mon = HotspotTrafficMonitor(clock=lambda: next(moments),
                                    counter_source=lambda: next(readings))
        first = mon.sample(active=True, interface="Wi-Fi Direct")
        second = mon.sample(active=True, interface="Wi-Fi Direct")
        self.assertEqual(first["sent_bps"], 0.0)
        self.assertEqual(second["sent_bps"], 22.5)
        self.assertEqual(second["recv_bps"], 25.0)
        self.assertFalse(second["capturing_payload"])
        self.assertFalse(second["forwarding_enabled_by_monitor"])

    def test_unrecognized_interface(self):
        mon = HotspotTrafficMonitor(counter_source=lambda: {})
        result = mon.sample(active=True, interface="unknown")
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "interface_not_found")

    def test_counter_reset_does_not_create_negative_rates(self):
        readings = iter([{"Virtual": counter(1000, 1000)},
                         {"Virtual": counter(4, 2)}])
        moments = iter([1.0, 2.0])
        mon = HotspotTrafficMonitor(clock=lambda: next(moments),
                                    counter_source=lambda: next(readings))
        mon.sample(active=True, interface="Virtual")
        result = mon.sample(active=True, interface="Virtual")
        self.assertEqual(result["sent_bps"], 0.0)

    def test_does_not_expose_hotspot_password(self):
        status = hotspot_status(SimpleNamespace(active=False,
                         virtual_iface=None, password="secret-password"))
        self.assertNotIn("password", status)


if __name__ == "__main__":
    unittest.main()
