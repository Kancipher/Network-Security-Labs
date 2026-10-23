# Network Security Labs: DNS and Wi-Fi Evidence

A three-person network-security course project investigating DNS cache poisoning,
DNSSEC validation, rogue Wi-Fi access points, and WPA2 key reinstallation testing.
The repository combines a small Python/Scapy DNS implementation with historical
reports, configuration files, screenshots, and packet captures.

**Current verification:** 18 offline tests pass; the declared Scapy dependency has no known advisory in the recorded scan. The two supplied Ethernet captures
were analyzed locally. Live DNS/Wi-Fi experiments were not rerun. The KRACK
screenshots do not establish the report's stronger claim of confirmed nonce reuse.

## Why this project

Understanding an attack requires distinguishing packet construction, a protocol
observation, and a demonstrated security outcome. These labs examine where DNS
and Wi-Fi trust can fail and what evidence is needed to evaluate a defense.
The portfolio revision adds deterministic checks and makes those boundaries clear.

## Implemented scope

| Component | What is supplied | Verification status |
| --- | --- | --- |
| DNS | Fixed-address Scapy query matching and response construction | Offline packet behavior tested; historical poisoning screenshots reviewed |
| DNSSEC | Team report and signed-answer screenshot with `ad` flag | Historical evidence; zone files, keys and resolver configuration absent |
| Evil Twin | hostapd/dnsmasq configuration, report and two Ethernet captures | Captures inspected offline; AP/device behavior not rerun |
| KRACK | Report and two screenshots using external `krackattacks-scripts` | Repeated Message 3 packets visible; successful key reinstallation not independently established |

The DNS script now requires an exact, case-insensitive IN/A question, the expected
IPv4 endpoints and UDP destination port 53. It rejects missing/multiple questions,
non-query opcodes and fragments. Importing it does not start capture. Running it
without `--live` constructs a synthetic packet only.

## Architecture

```mermaid
flowchart TD
    C["Client: 192.168.1.30"] --> R["Resolver: 192.168.1.20"]
    R --> A["Authoritative server: 192.168.1.40"]
    R -. "Observed query on isolated network" .-> L["Scapy lab host: 192.168.1.10"]
    L -. "Constructed response" .-> R
```

This diagram describes the historical DNS lab, not an automatically provisioned
network. The pure `build_response()` function can be exercised without these VMs.
For Wi-Fi, hostapd provides the WPA2-PSK/CCMP AP; dnsmasq provides DHCP/DNS;
Wireshark/tcpdump were used for historical capture. KRACK testing used the external
researcher's tool, not a locally implemented WPA2 exploit.

## Technologies

| Technology | Role |
| --- | --- |
| Python 3.12 / Scapy 2.7.0 | Packet construction, decoding and offline regression tests |
| BIND 9 / `dig` | Historical authoritative/resolver and DNSSEC lab |
| hostapd / dnsmasq | Historical AP and DHCP/DNS configuration |
| Wireshark / tcpdump | Historical packet collection and inspection |
| `unittest` / GitHub Actions | Automated offline checks |

Scapy is pinned to the version executed during this review. Historical VM/package
versions are not completely recorded; the DNSSEC screenshot shows a `dig` 9.18.39
Ubuntu package, which does not establish the versions of every BIND server.

## Run the offline demonstration

From the repository root, with Python 3.12:

```bash
python3 -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell alternative: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python tools/offline.py demo
python tools/offline.py test
```

Observed demo output:

```text
Offline example: id=1234, destination_port=42000, answer=192.168.1.10
Synthetic packet construction only; no resolver or DNSSEC test was run.
```

The offline runner disables Scapy's interface/route discovery during import. It
supports byte/file operations in environments where even Netlink sockets are denied.
It offers no live mode and does not change the host's network configuration.

## Inspect supplied evidence

```bash
python tools/offline.py capture \
  EvilTwin-project/Wireshark/evil-twin-demo.pcap \
  EvilTwin-project/Wireshark/evil-twin-lab-capture.pcap
```

| Capture | Packets | UDP DNS queries / replies | DHCP packets | TCP port 80 packets |
| --- | ---: | ---: | ---: | ---: |
| `evil-twin-demo.pcap` | 1,367 | 541 / 519 | 21 | 76 |
| `evil-twin-lab-capture.pcap` | 421 | 148 / 148 | 0 | 113 |

Counts are packets, not unique transactions, sessions, requests, people or devices.
Both captures use Ethernet linktype 1 and contain no EAPOL packets. They cannot
establish a WPA2 radio handshake or KRACK key reinstallation. The summarizer emits
aggregate counts and a SHA-256, without DNS names, IP/MAC addresses or payloads.
See [capture-summary.json](docs/capture-summary.json) and [validation](docs/VALIDATION.md).

## Security design and limitations

- This is an isolated educational lab, not a production DNS service or a scanner.
  No authentication service, cloud deployment or compliance certification is implemented.
- DNSSEC authenticates DNS data through a valid trust path. Enabling a setting or
  receiving an RRSIG alone is not enough. The private historical zone requires its
  own valid trust anchor; bogus data may lead to SERVFAIL rather than a correct answer.
- A WPA2-PSK rogue AP needs compatible authentication, including the shared key.
  Sharing an SSID alone does not guarantee a client connects. Control of an AP does
  not imply decryption of HTTPS application content.
- Repeated handshake Message 3 packets can be normal retransmissions. Proving
  key reinstallation requires appropriate client/tool/packet evidence beyond a
  changed BSSID or the screenshot supplied here.
- The historical `.local` zone is retained to match the submitted evidence. It can
  conflict with multicast DNS and is not a recommended new unicast lab namespace.
- The embedded Wi-Fi passphrase was removed from the configuration and redacted
  from PDF page 3 of the portfolio report copy. The original upload is unchanged.
  If reused anywhere, the owner must rotate it; no credential was tested.
- Captures and reports retain historical device identifiers and browsing metadata.
  Keep a newly imported repository private until publication rights and privacy
  have been checked; the aggregate summary is preferable for a public demonstration.

## Live lab boundary

Read [LAB_NOTES.md](docs/LAB_NOTES.md) first. The original BIND setup files,
signing material and enable/disable scripts are missing, so this checkout cannot
rebuild the complete DNS experiment. Do not disable DNSSEC on a normal resolver.

The existing fixed-scope live DNS entry point remains available only for an already
prepared, authorized isolated VM network:

```bash
sudo .venv/bin/python DNS-project/attack_script.py --live --interface eth0 --timeout 60
```

Select the actual isolated interface and verify the route to the lab resolver;
Scapy's layer-3 send uses the host routing table. A private IP address is not proof
of isolation. The script does not configure BIND, routing, DNSSEC, bridges or NAT.
No live operation was executed in this review.

For hostapd, copy `EvilTwin-project/Setup/hostapd.conf` to an ignored
`hostapd.local.conf` and set the actual regulatory country, lab interface and a
unique local-only `wpa_passphrase`. The tracked file intentionally lacks the key
and country setting; it is a template, not a complete runnable AP configuration.
The DHCP configuration remains bound to the historical lab interface and subnet.

## Evidence and attribution

Team: **Omar Ganna, Ahmed Abdeen, Mohamed Mansour**. Reports date to May 14, 2026.
History associates Omar's account with DNS/Evil Twin file imports and README work,
and Ahmed's account with KRACK additions. Imports do not establish sole authorship.
[PROVENANCE.md](docs/PROVENANCE.md) records the baseline, upstream tooling,
redaction and uncertainty. No license has been assigned to collaborators' work.

Historical DNS example (not regenerated during this review):

![Historical resolver cache containing the lab answer](DNS-project/screenshots/poisonedCache.png)

Reports: [DNS](DNS-project/DNS_report.pdf),
[Evil Twin, credential-redacted portfolio copy](EvilTwin-project/Eviltwin_report.pdf),
[KRACK](Krack-project/Krack_Attack_Report.pdf).
Read the [review corrections](docs/REVIEW.md) alongside the historical conclusions.

## Development and next steps

Run `python tools/offline.py test` and `python -m compileall -q DNS-project tools tests`
before proposing changes. Keep new observations separate from historical evidence;
never record real credentials in fixtures or captures. The configured workflow runs
these offline checks and a known-advisory dependency audit with read-only repository permissions. For hosted results, inspect the latest GitHub Actions run on the review branch.

Highest-value follow-ups are recovering sanitized BIND configurations, recording a
complete isolated DNSSEC reproduction, and rerunning the KRACK client test with
full logs, exact versions and an appropriate positive/negative comparison. Keep
original reports intact and record any corrections separately.

References: [BIND DNSSEC guide](https://bind9.readthedocs.io/en/stable/dnssec-guide.html),
[Scapy documentation](https://scapy.readthedocs.io/),
[original KRACK research](https://www.krackattacks.com/),
[upstream client-test toolkit](https://github.com/vanhoefm/krackattacks-scripts).
