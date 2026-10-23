"""Fixed-scope DNS lab: offline packet construction; explicit live capture."""
import argparse
import logging
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, UDP

RESOLVER_IP = "192.168.1.20"
AUTH_SERVER_IP = "192.168.1.40"
TARGET_DOMAIN = b"www.target.local."
FAKE_IP = "192.168.1.10"
RESPONSE_COUNT = 20
LOG = logging.getLogger(__name__)


def build_response(packet):
    """Build one response for a single standard IN/A lab query, else None.

    Constructs bytes only; does not show resolver acceptance or cache poisoning.
    Keeps the original lab addresses, answer and TTL.
    """
    if not all(packet.haslayer(layer) for layer in (IP, UDP, DNS)):
        return None
    ip, udp, dns = packet[IP], packet[UDP], packet[DNS]
    if (ip.src != RESOLVER_IP or ip.dst != AUTH_SERVER_IP
            or udp.dport != 53 or dns.qr != 0 or dns.opcode != 0
            or ip.frag != 0 or ip.flags.MF):
        return None
    if dns.qdcount not in (None, 1) or len(dns.qd) != 1:
        return None
    question = dns.qd[0]
    if not isinstance(question, DNSQR):
        return None
    if (question.qtype != 1 or question.qclass != 1
            or question.qname.lower() != TARGET_DOMAIN):
        return None
    return (IP(src=AUTH_SERVER_IP, dst=RESOLVER_IP)
            / UDP(sport=53, dport=udp.sport)
            / DNS(id=dns.id, qr=1, aa=1, rd=dns.rd, ra=0,
                  qd=question.copy(),
                  an=DNSRR(rrname=question.qname, type="A", rclass="IN",
                           ttl=3600, rdata=FAKE_IP)))


def demo():
    """Build/decode a synthetic exchange without opening network sockets."""
    query = (IP(src=RESOLVER_IP, dst=AUTH_SERVER_IP)
             / UDP(sport=42000, dport=53)
             / DNS(id=1234, rd=1, qd=DNSQR(qname=TARGET_DOMAIN)))
    reply = IP(bytes(build_response(query)))
    print(f"Offline example: id={reply[DNS].id}, "
          f"destination_port={reply[UDP].dport}, answer={reply[DNS].an[0].rdata}")
    print("Synthetic packet construction only; no resolver or DNSSEC test was run.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true",
                        help="capture/send only inside the authorized isolated DNS lab")
    parser.add_argument("--interface", help="isolated lab interface")
    parser.add_argument("--timeout", type=int, default=60,
                        help="capture seconds (1-300)")
    args = parser.parse_args(argv)
    if not 1 <= args.timeout <= 300:
        parser.error("--timeout must be between 1 and 300")
    if not args.live:
        demo()
        return 0
    if not args.interface:
        parser.error("--live requires --interface")
    from scapy.error import Scapy_Exception
    from scapy.sendrecv import send, sniff

    def respond(packet):
        reply = build_response(packet)
        if reply is not None:
            send(reply, count=RESPONSE_COUNT, verbose=False)
            LOG.info("Sent lab response for query ID %d", packet[DNS].id)

    try:
        sniff(iface=args.interface,
              filter=f"udp dst port 53 and src host {RESOLVER_IP} "
                     f"and dst host {AUTH_SERVER_IP}",
              prn=respond, store=False, timeout=args.timeout)
    except (OSError, Scapy_Exception) as error:
        LOG.error("Lab capture failed: %s", error)
        return 1
    except KeyboardInterrupt:
        LOG.info("Lab capture stopped")
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    raise SystemExit(main())
