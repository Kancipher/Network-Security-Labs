"""Aggregate Ethernet evidence without printing identifiers or payloads."""
import hashlib
from pathlib import Path
from scapy.layers.dhcp import BOOTP
from scapy.layers.dns import DNS
from scapy.layers.eap import EAPOL
from scapy.layers.inet import TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import RawPcapReader


def summarize(path):
    path = Path(path)
    counts = dict(packets=0, captured_bytes=0, dns_queries=0, dns_replies=0,
                  dhcp_packets=0, eapol_packets=0, tcp_port_80_packets=0,
                  tcp_port_443_packets=0, truncated_packets=0)
    with RawPcapReader(str(path)) as reader:
        if reader.linktype != 1:
            raise ValueError("Only Ethernet linktype 1 captures are supported")
        for raw, metadata in reader:
            counts["packets"] += 1
            counts["captured_bytes"] += len(raw)
            counts["truncated_packets"] += int(metadata.wirelen > len(raw))
            packet = Ether(raw)
            if packet.haslayer(DNS) and packet.haslayer(UDP):
                counts["dns_replies" if packet[DNS].qr else "dns_queries"] += 1
            counts["dhcp_packets"] += int(packet.haslayer(BOOTP))
            counts["eapol_packets"] += int(packet.haslayer(EAPOL))
            if packet.haslayer(TCP):
                ports = (packet[TCP].sport, packet[TCP].dport)
                counts["tcp_port_80_packets"] += int(80 in ports)
                counts["tcp_port_443_packets"] += int(443 in ports)
    with path.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    return {"file": path.name, "sha256": digest, "linktype": 1, **counts}
