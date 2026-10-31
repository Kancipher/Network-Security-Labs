# Offline demonstrations

[README](../README.md) · [Setup](SETUP.md) · [Evidence](EVIDENCE.md) · [Tests](TESTING.md)

## Synthetic DNS exchange

After [installation](SETUP.md), run from the repository root:

```bash
python tools/offline.py demo
```

Actual output reproduced on **30 October 2026**:

```text
Offline example: id=1234, destination_port=42000, answer=192.168.1.10
Synthetic packet construction only; no resolver or DNSSEC test was run.
```

[Plain output transcript](evidence/presentation-demo.txt). The demo builds a query, calls the existing response builder, serializes/decodes the reply with Scapy, and prints selected fields. ID 1234 is the synthetic DNS transaction ID; 42000 is the resolver-side UDP source port to which the reply is addressed. The answer is the retained lab address. This does not show a resolver accepting or caching it.

## Historical capture analysis

```bash
python tools/offline.py capture \
  EvilTwin-project/Wireshark/evil-twin-demo.pcap \
  EvilTwin-project/Wireshark/evil-twin-lab-capture.pcap
```

Both supplied files were downloaded from current GitHub file views and decoded locally on 30 October. Their complete JSON summaries, including hashes, exactly matched [`capture-summary.json`](capture-summary.json):

| Capture | Packets | UDP DNS queries / replies | DHCP | EAPOL | TCP port 80 | TCP port 443 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `evil-twin-demo.pcap` | 1,367 | 541 / 519 | 21 | 0 | 76 | 39 |
| `evil-twin-lab-capture.pcap` | 421 | 148 / 148 | 0 | 0 | 113 | 0 |

These are packet counts, not unique transactions, clients, sessions, or people. Both files are Ethernet linktype 1, with zero truncated records in the summary. They cannot establish a WPA2 radio handshake or key reinstallation. The output does not print identifiers/payloads, but the underlying files still contain historical metadata.

## Original demonstrations and reports

The original [DNS cache screenshot](../DNS-project/screenshots/poisonedCache.png) and [DNS report](../DNS-project/DNS_report.pdf) preserve historical lab observations. The [Evil Twin report](../EvilTwin-project/Eviltwin_report.pdf) is the previously credential-redacted portfolio copy; the [KRACK report](../Krack-project/Krack_Attack_Report.pdf) must be read with the [review corrections](REVIEW.md).

No screenshot in this pass is presented as a new live DNSSEC/Wi-Fi experiment. Prefer the offline output and aggregate counts for demonstrations until publication/privacy review and fuller lab reproduction are complete. [Claim-to-evidence guide](EVIDENCE.md).
