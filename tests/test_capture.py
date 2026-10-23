import json
import tempfile
import unittest
from pathlib import Path
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap
from scapy.error import Scapy_Exception
from tools.summarize_capture import summarize


class CaptureTests(unittest.TestCase):
    def test_synthetic_capture_counts_and_privacy(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.pcap"
            packets = [Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02")/IP(src="192.0.2.1", dst="192.0.2.2")/UDP(sport=40000, dport=53)/DNS(qd=DNSQR(qname="private.example.")),
                       Ether(src="00:00:00:00:00:02", dst="00:00:00:00:00:01")/IP(src="192.0.2.2", dst="192.0.2.1")/UDP(sport=53, dport=40000)/DNS(qr=1),
                       Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02")/IP(src="192.0.2.1", dst="192.0.2.2")/TCP(dport=80)/Raw(b"GET /private HTTP/1.1\r\n")]
            wrpcap(str(path), packets)
            result = summarize(path)
            self.assertEqual((result["packets"], result["dns_queries"], result["dns_replies"], result["tcp_port_80_packets"]), (3, 1, 1, 1))
            self.assertEqual(len(result["sha256"]), 64)
            output = json.dumps(result)
            for private in ("private.example", "192.0.2.1", "GET /private"):
                self.assertNotIn(private, output)

    def test_missing_capture_fails(self):
        with self.assertRaises(FileNotFoundError):
            summarize("missing-file.pcap")

    def test_invalid_capture_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.pcap"
            path.write_bytes(b"not a capture")
            with self.assertRaises(Scapy_Exception):
                summarize(path)
