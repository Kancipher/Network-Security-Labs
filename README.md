# Network Security Labs — DNS and Wi-Fi

Explore DNS response handling and Wi-Fi security evidence through Python/Scapy tests, reproducible offline demos, and packet-capture analysis.

[Demo](docs/DEMO.md) · [Quick start](#quick-start) · [Architecture](docs/ARCHITECTURE.md) · [Evidence guide](docs/EVIDENCE.md) · [Tests](docs/TESTING.md)

This team course project investigates DNS cache poisoning, DNSSEC validation, rogue access points, and WPA2 key reinstallation testing. Its executable core constructs narrowly scoped DNS responses and summarizes historical Ethernet captures. The useful engineering distinction is between creating a packet, observing traffic, and proving a security outcome.

## Key features

- **Strict DNS packet contract:** exact case-insensitive IN/A question matching, expected IPv4 endpoints/UDP port, and rejection of fragments or malformed question counts.
- **Offline-first execution:** the demo constructs and decodes synthetic packets without capture/send; importing the DNS module does not start capture.
- **Repeatable capture analysis:** aggregate DNS, DHCP, EAPOL, and TCP-port counts plus SHA-256, without printing addresses, queried names, or payloads.
- **Meaningful regression tests:** 18 checks cover packet fields after serialization, rejected inputs, import/CLI behavior, mocked live callbacks, and capture handling.
- **Evidence-aware documentation:** original reports and screenshots are retained, with explicit DNSSEC, radio, and KRACK validation limits.

## Quick start

From the repository root, using Python **3.12**:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python tools/offline.py demo
python tools/offline.py test
```

Windows activation and capture-analysis commands are in [setup](docs/SETUP.md). No VM network, radio adapter, root privileges, or live traffic is needed for this offline path.

Actual demo output, reproduced **30 October 2026**:

```text
Offline example: id=1234, destination_port=42000, answer=192.168.1.10
Synthetic packet construction only; no resolver or DNSSEC test was run.
```

[Reproduce the demonstration and capture analysis](docs/DEMO.md).

## Lab scope and evidence

| Area | Supplied implementation/material | What is verified |
| --- | --- | --- |
| DNS | Fixed-scope Scapy response builder and historical screenshots/report | Offline packet behavior; historical cache observations remain historical |
| DNSSEC | Team report and signed-answer screenshot | Historical evidence only; zone files, signing material, and resolver/trust configuration are absent |
| Evil Twin | hostapd/dnsmasq templates and two Ethernet captures | Both files decoded offline; 1,367 and 421 packets, with matching recorded hashes/counts |
| KRACK | Report/screenshots from an external research toolkit | Repeated Message 3 observation; successful key reinstallation/nonce reuse is not independently established |

The captures use Ethernet linktype 1 and contain **zero EAPOL packets**. They cannot establish a WPA2 radio handshake or KRACK outcome. Counts refer to packets, not unique transactions, devices, or people. [Claim-to-evidence guide](docs/EVIDENCE.md).

## Technologies and architecture

| Technology | Role |
| --- | --- |
| Python 3.12, Scapy 2.7.0 | Packet construction, byte round-trips, capture decoding, and offline runner |
| unittest, GitHub Actions, pip-audit | Regression tests, compilation checks, and known-advisory scanning |
| BIND 9, `dig` | Historical DNS/DNSSEC lab; complete configuration is not supplied |
| hostapd, dnsmasq | Historical WPA2-PSK/CCMP AP and DHCP/DNS configuration templates |
| Wireshark, tcpdump | Historical packet collection and inspection |

[`tools/offline.py`](tools/offline.py) runs the demo/tests or calls the capture summarizer. The DNS response builder is separate from live I/O, so its behavior can be tested without the historical VMs. [Component map, packet contract, and topology](docs/ARCHITECTURE.md).

## Validation and limits

On **30 October 2026**, all **18 offline tests passed**, the demo and compilation checks passed, and both complete capture summaries matched the recorded evidence. A fresh pip-audit scan found no known advisory for the pinned Scapy dependency. [Commands, scope, and dated results](docs/TESTING.md).

No live DNS/Wi-Fi experiment was rerun. The missing BIND setup prevents a complete DNSSEC reproduction. A shared SSID does not by itself establish WPA2 authentication, AP control does not decrypt HTTPS, and handshake retransmission alone does not prove key reinstallation. [Evidence interpretation](docs/EVIDENCE.md) · [Live-lab prerequisites and cleanup boundaries](docs/LAB_NOTES.md).

## Documentation and team

[Setup](docs/SETUP.md) · [Architecture](docs/ARCHITECTURE.md) · [Demo](docs/DEMO.md) · [Evidence](docs/EVIDENCE.md) · [Testing](docs/TESTING.md) · [Technical review](docs/REVIEW.md)

Team: **Omar Ganna, Ahmed Abdeen, Mohamed Mansour**. The reports date to May 14, 2026. This standalone portfolio copy preserves the relationship to `Kancipher/Netsec-Project`, a fork of `AhmedAbdeen7/Netsec-Project`. Repository imports do not establish sole authorship; later tests/tooling were prepared with AI assistance. [Provenance, source inventory, and licensing](docs/PROVENANCE.md).

Historical captures/reports retain device identifiers and browsing metadata. This copy remains private pending privacy and publication-rights review. No license has been assigned. Use branches/PRs, keep new credentials and private telemetry out of commits, and distinguish newly executed results from historical observations.
