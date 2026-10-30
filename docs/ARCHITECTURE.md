# Architecture and packet behavior

[README](../README.md) · [Evidence](EVIDENCE.md) · [Tests](TESTING.md)

## Component map

| Source | Responsibility |
| --- | --- |
| [`DNS-project/attack_script.py`](../DNS-project/attack_script.py) | Pure `build_response()`, synthetic demo, and separately guarded live capture/send entry point |
| [`tools/offline.py`](../tools/offline.py) | Scapy import configuration, unittest discovery, demo dispatch, capture JSON/error handling |
| [`tools/summarize_capture.py`](../tools/summarize_capture.py) | Streaming Ethernet PCAP decoding, aggregate counts, and SHA-256 |
| [`tests/test_dns.py`](../tests/test_dns.py) | Wire-field contract, rejected inputs, safe import/default behavior, CLI/live-path mocks |
| [`tests/test_capture.py`](../tests/test_capture.py) | Synthetic capture counts, output-identifier omission, and invalid/missing files |
| [`offline-checks.yml`](../.github/workflows/offline-checks.yml) | Python 3.12 offline tests/demo/compilation and pinned-dependency advisory check |

The executable code is small and intentionally fixed to the original DNS lab. It does not implement BIND, DNSSEC validation, an AP, or the external KRACK toolkit.

## Historical DNS topology

```mermaid
flowchart TD
    C["Client VM .30"] -->|"Lookup"| R["Resolver VM .20"]
    R -->|"DNS question"| A["Authoritative VM .40"]
    A -->|"DNS answer"| R
    R -->|"Result"| C
    L["Lab host .10"] -.->|"Constructed lab response"| R
```

All four VMs belonged to the historical 192.168.1.0/24 internal network. The diagram explains the report, not a new network execution. The offline builder needs none of these VMs and cannot establish resolver acceptance by serializing a response.

## DNS packet contract

`build_response(packet)` returns a response or `None`. A candidate must contain IPv4, UDP, and DNS; travel from the fixed resolver to the authoritative address on UDP destination 53; be a standard query; and be unfragmented. It must carry exactly one IN/A question for `www.target.local.` with case-insensitive exact matching. Missing/multiple questions, inconsistent counts, other opcodes/classes/types, wrong endpoints/ports and suffix/subdomain near-matches are rejected.

Accepted replies reverse the IP endpoints and UDP flow, preserve transaction ID, question spelling and RD bit, set QR/AA, clear RA, and return the fixed lab answer with TTL 3600. Tests serialize and decode bytes to check the resulting wire fields. The historical `.local` namespace is retained to match evidence; it can conflict with multicast DNS and is not recommended for a new unicast lab.

Import is side-effect free with respect to capture/send. The default entry point calls the synthetic demo; live I/O requires `--live` and explicit interface/timeout bounds. Tests mock capture/send when exercising live-path behavior. They do not transmit packets or verify a cache-poisoning outcome.

## Capture analysis

`RawPcapReader` iterates packet records rather than loading the entire capture. Only Ethernet linktype 1 is accepted. The summarizer counts packets/captured bytes/truncation, UDP DNS queries/replies, BOOTP/DHCP, EAPOL, and TCP packets with port 80 or 443 at either endpoint. A second file pass computes SHA-256.

The output contains basename, hash, linktype and aggregates. It omits IP/MAC addresses, queried names, and payloads; it does not anonymize the source file. Packet counts are not unique sessions, requests, devices, or users. Port numbers are classifications, not decrypted-content analysis. No performance benchmark was executed.

## Design tradeoffs and future work

Separating packet construction from capture/send supports deterministic regression tests. Keeping the fixed original flow limits accidental scope expansion but makes this unsuitable as a general DNS service. Offline tests establish implementation behavior; a valid trust path and real resolver/client evidence are separate requirements.

For Wi-Fi, hostapd/dnsmasq templates describe the historical AP/DHCP/DNS roles. The captures contain Ethernet traffic, not a demonstrated radio handshake. KRACK materials document use of external tooling. [Evidence guide](EVIDENCE.md) explains what the supplied observations can and cannot support.

Highest-value next steps are sanitized BIND configuration recovery, a complete isolated signed-zone positive/negative validation record, full KRACK client/tool/version logs and a suitable comparator, and sanitized public capture fixtures. None was implemented in this presentation pass.
