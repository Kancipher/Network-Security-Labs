import contextlib
import importlib.util
import io
import unittest
from pathlib import Path
from unittest.mock import patch
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP, TCP
from scapy.packet import Raw

SOURCE = Path(__file__).resolve().parents[1] / "DNS-project" / "attack_script.py"


def load_lab():
    spec = importlib.util.spec_from_file_location("dns_lab", SOURCE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lab = load_lab()


def query(**fields):
    return (IP(src=lab.RESOLVER_IP, dst=lab.AUTH_SERVER_IP)
            / UDP(sport=42000, dport=53)
            / DNS(id=517, rd=1, qd=DNSQR(qname=lab.TARGET_DOMAIN, **fields)))


class DNSLabTests(unittest.TestCase):
    def test_import_does_not_capture_or_send(self):
        with patch("scapy.sendrecv.sniff") as sniff, patch("scapy.sendrecv.send") as send:
            load_lab()
            sniff.assert_not_called()
            send.assert_not_called()

    def test_response_wire_fields(self):
        response = IP(bytes(lab.build_response(IP(bytes(query())))))
        self.assertEqual((response.src, response.dst), (lab.AUTH_SERVER_IP, lab.RESOLVER_IP))
        self.assertEqual((response[UDP].sport, response[UDP].dport), (53, 42000))
        dns = response[DNS]
        self.assertEqual((dns.id, dns.qr, dns.aa, dns.rd, dns.ra), (517, 1, 1, 1, 0))
        self.assertEqual((dns.qdcount, dns.ancount), (1, 1))
        self.assertEqual(dns.qd[0].qname, lab.TARGET_DOMAIN)
        self.assertEqual((dns.an[0].rdata, dns.an[0].ttl), (lab.FAKE_IP, 3600))

    def test_recursion_bit_is_preserved(self):
        packet = query()
        packet[DNS].rd = 0
        self.assertEqual(lab.build_response(packet)[DNS].rd, 0)

    def test_case_insensitive_exact_name_preserves_question(self):
        packet = query()
        packet[DNS].qd[0].qname = b"WWW.TARGET.LOCAL."
        self.assertEqual(lab.build_response(packet)[DNS].qd[0].qname, b"WWW.TARGET.LOCAL.")

    def test_unrelated_and_subdomain_names_are_rejected(self):
        for name in (b"notwww.target.local.", b"www.target.local.attacker.", b"x.www.target.local."):
            with self.subTest(name=name):
                packet = query()
                packet[DNS].qd[0].qname = name
                self.assertIsNone(lab.build_response(packet))

    def test_other_types_and_classes_are_rejected(self):
        for fields in ({"qtype": "AAAA"}, {"qtype": "MX"}, {"qclass": "CH"}):
            with self.subTest(fields=fields):
                self.assertIsNone(lab.build_response(query(**fields)))

    def test_missing_layers_are_rejected(self):
        for packet in (Raw(b"bad"), IP(src="192.0.2.1", dst="192.0.2.2")/TCP(), DNS(), UDP()/DNS()):
            with self.subTest(packet=packet.summary()):
                self.assertIsNone(lab.build_response(packet))

    def test_wrong_flow_and_responses_are_rejected(self):
        for layer, field, value in ((IP, "src", "192.168.1.30"), (IP, "dst", "192.168.1.10"),
                                    (UDP, "dport", 999), (DNS, "qr", 1), (DNS, "opcode", 2)):
            with self.subTest(field=field, value=value):
                packet = query()
                setattr(packet[layer], field, value)
                self.assertIsNone(lab.build_response(packet))

    def test_missing_and_multiple_questions_are_rejected(self):
        for questions in ([], [DNSQR(qname=lab.TARGET_DOMAIN), DNSQR(qname=b"other.local.")]):
            packet = query()
            packet[DNS].qd = questions
            self.assertIsNone(lab.build_response(packet))

    def test_inconsistent_question_count_is_rejected(self):
        packet = query()
        packet[DNS].qdcount = 2
        self.assertIsNone(lab.build_response(packet))

    def test_fragmented_packets_are_rejected(self):
        for field, value in (("frag", 1), ("flags", "MF")):
            packet = query()
            setattr(packet[IP], field, value)
            self.assertIsNone(lab.build_response(packet))

    def test_default_demo_does_not_capture_or_send(self):
        with patch("scapy.sendrecv.sniff") as sniff, patch("scapy.sendrecv.send") as send:
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(lab.main([]), 0)
            self.assertIn("id=1234", output.getvalue())
            sniff.assert_not_called()
            send.assert_not_called()

    def test_live_requires_interface_and_valid_timeout(self):
        for args in (["--live"], ["--timeout", "0"], ["--timeout", "301"]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    lab.main(args)
                self.assertEqual(error.exception.code, 2)

    def test_live_callback_sends_only_matching_query(self):
        def captured(**kwargs):
            self.assertEqual(kwargs["iface"], "lab0")
            self.assertEqual(kwargs["timeout"], 3)
            self.assertFalse(kwargs["store"])
            kwargs["prn"](query())
            kwargs["prn"](query(qtype="AAAA"))
        with patch("scapy.sendrecv.sniff", side_effect=captured), patch("scapy.sendrecv.send") as send:
            self.assertEqual(lab.main(["--live", "--interface", "lab0", "--timeout", "3"]), 0)
            self.assertEqual(send.call_count, 1)
            self.assertEqual(send.call_args.kwargs, {"count": 20, "verbose": False})

    def test_capture_permission_error_returns_failure(self):
        with patch("scapy.sendrecv.sniff", side_effect=PermissionError("denied")):
            with self.assertLogs(lab.LOG, level="ERROR"):
                self.assertEqual(lab.main(["--live", "--interface", "lab0"]), 1)
