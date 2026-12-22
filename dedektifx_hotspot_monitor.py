"""Local hosted-hotspot traffic *metadata* for the existing DEDEKTIF X dashboard.

Reads Windows/psutil network interface counters. It does not capture packets,
redirect network paths, intercept TLS, or collect content/credentials.
"""
import threading
import time

try:
    import psutil
except ImportError:
    psutil = None


class HotspotTrafficMonitor:
    def __init__(self, clock=None, counter_source=None):
        self._clock = clock or time.monotonic
        self._counter_source = counter_source
        self._lock = threading.Lock()
        self._samples = {}

    def sample(self, *, active=False, interface=None):
        result = {
            "ok": True, "active": bool(active), "interface": interface or "",
            "source": "local-interface-counters", "capturing_payload": False,
            "forwarding_enabled_by_monitor": False, "bytes_sent": 0,
            "bytes_recv": 0, "sent_bps": 0.0, "recv_bps": 0.0,
            "packets_sent": 0, "packets_recv": 0,
        }
        if not active or not interface:
            return result
        if psutil is None and self._counter_source is None:
            return dict(result, ok=False, error="psutil_not_installed")
        try:
            counters = self._counter_source() if self._counter_source else psutil.net_io_counters(pernic=True)
        except (OSError, RuntimeError):
            return dict(result, ok=False, error="counter_read_failed")
        current = counters.get(interface)
        if current is None:
            return dict(result, ok=False, error="interface_not_found")
        now = self._clock()
        tx = int(current.bytes_sent)
        rx = int(current.bytes_recv)
        if tx < 0 or rx < 0:
            return dict(result, ok=False, error="invalid_counters")
        with self._lock:
            previous = self._samples.get(interface)
            self._samples[interface] = (now, tx, rx)
            if len(self._samples) > 16:
                self._samples = {interface: self._samples[interface]}
        tx_rate = rx_rate = 0.0
        if previous is not None:
            seconds = now - previous[0]
            if seconds > 0 and tx >= previous[1] and rx >= previous[2]:
                tx_rate = (tx - previous[1]) / seconds
                rx_rate = (rx - previous[2]) / seconds
        return dict(
            result,
            bytes_sent=tx, bytes_recv=rx,
            packets_sent=int(current.packets_sent),
            packets_recv=int(current.packets_recv),
            sent_bps=round(tx_rate, 1), recv_bps=round(rx_rate, 1),
        )


MONITOR = HotspotTrafficMonitor()


def hotspot_status(fake_wifi):
    """Return counters only for the app's *own* known active hotspot interface."""
    if fake_wifi is None:
        return MONITOR.sample()
    return MONITOR.sample(
        active=bool(getattr(fake_wifi, "active", False)),
        interface=getattr(fake_wifi, "virtual_iface", None),
    )
