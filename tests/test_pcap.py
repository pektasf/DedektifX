"""Offline PCAP parser tests with generated synthetic Ethernet packets."""
import ipaddress
from pathlib import Path
import struct
import tempfile
import unittest
from dedektifx_pcap import summarize_pcap


def make_packet(proto=6):
    eth = b"\x00" * 12 + b"\x08\x00"
    ip = bytes([0x45, 0, 0, 20, 0, 0, 0, 0, 64, proto, 0, 0])
    ip += ipaddress.IPv4Address("192.0.2.5").packed
    ip += ipaddress.IPv4Address("198.51.100.8").packed
    return eth + ip


def make_pcap(packet):
    global_header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    packet_header = struct.pack("<IIII", 1, 0, len(packet), len(packet))
    return global_header + packet_header + packet


class OfflinePcapTests(unittest.TestCase):
    def test_tcp_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "owned.pcap"
            p.write_bytes(make_pcap(make_packet()))
            data = summarize_pcap(p)
            self.assertEqual(data["packets"], 1)
            self.assertEqual(data["protocol_counts"]["TCP"], 1)
            self.assertEqual(data["top_flows"][0]["src"], "192.0.2.5")
            self.assertFalse(data["payload_recorded"])

    def test_reject_pcapng(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "not.pcap"
            p.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 24)
            with self.assertRaises(ValueError):
                summarize_pcap(p)

    def test_truncated_record(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "incomplete.pcap"
            p.write_bytes(make_pcap(make_packet())[:-5])
            data = summarize_pcap(p)
            self.assertEqual(data["incomplete_records"], 1)

    def test_reject_large_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "large.pcap"
            with p.open("wb") as f:
                f.truncate(25 * 1024 * 1024 + 1)
            with self.assertRaises(ValueError):
                summarize_pcap(p)

    def test_unsupported_linktype(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "unsupported.pcap"
            p.write_bytes(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 101))
            with self.assertRaises(ValueError):
                summarize_pcap(p)


if __name__ == "__main__":
    unittest.main()
