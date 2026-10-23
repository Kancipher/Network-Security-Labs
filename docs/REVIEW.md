# Technical and recruiter review

## Prioritized findings

| Priority | Classification | Evidence and impact | Resolution |
| --- | --- | --- | --- |
| High | Confirmed security hygiene defect | Embedded passphrase in hostapd config and Evil Twin PDF p3 | Removed from template; PDF derivative redacted; owner rotation still needed if reused |
| High | Confirmed behavioral defects | attack_script.py substring matching accepts unrelated suffix; accepts AAAA/wrong UDP port; missing question crashes | Exact IN/A flow validation and regression tests |
| High | Confirmed unwanted side effect | Module-level sniff starts on import | Main guard; offline default; explicit bounded live mode |
| High | Documentation overclaim | KRACK report pp5–6 infers confirmed key reinstallation from screenshots | Reclassified as historical claim requiring full outcome evidence |
| Medium | Reproducibility defect | README references absent BIND files/scripts and wrong script path | README paths fixed; missing prerequisites explicit |
| Medium | Documentation overclaim | Evil Twin explanation implies SSID alone guarantees WPA2 connection and full interception | PSK/authentication and HTTPS limits explained |
| Medium | Reproducibility gap | No dependency pin, tests or CI | Scapy pin, 18 offline tests, offline workflow |
| Medium | Privacy concern | PCAPs/reports contain device identifiers and browsing metadata | Aggregate output added; private import recommended pending publication review |
| Low | Environment concern | Hardcoded interface and US country setting | Interface explicit for live DNS; actual country required in local AP config |

## Claim-to-evidence matrix

| Claim | Source | Status | Evidence | Limit / action |
| --- | --- | --- | --- | --- |
| Constructs spoofed A response matching transaction ID/source port | DNS script | Implemented | New offline round-trip test | Does not prove cache acceptance |
| Historical cache poisoned | DNS PDF pp4–7; cache screenshot | Historical evidence | Return address and cache entry visually reviewed | Original DNS pcap/configs unavailable; not rerun |
| Historical DNSSEC signed/validated answer | DNS PDF pp7–8; dnssec_activated.png | Historical evidence | `ad` and RRSIG visually present | Trust setup/config not supplied; no independent validation rerun |
| Evil Twin traffic collected | Both pcaps; Evil Twin PDF p5 | Verified file contents | 1,367/421 Ethernet packets; DNS/DHCP/TCP counts | Does not establish device count or wireless handshake |
| Repeated handshake Message 3 | KRACK screenshot | Historical observation | Repeated Message 3 rows visible | Retransmission alone is not key/nonce reuse proof |
| Client confirmed vulnerable to CVE-2017-13077 | KRACK PDF p6 | Unverified historical claim | Terminal screenshot shows setup and warning, no conclusive success line | Recover full log, versions and nonce/key evidence |
| Patched comparison tested | KRACK PDF p8 | Documented only | Illustrative text snippets | No paired machine logs/captures supplied |

All 22 archive files were inventoried. The four text source/config/README files
were read fully. All 25 PDF pages were extracted and visually reviewed in page
sheets; both KRACK screenshots and all 11 DNS screenshots were inspected. Both
pcaps were decoded offline. Visual evidence is historical, not a new execution.
No submodules, dependency lockfiles, workflows or additional branches were found
in the inspected original tree; only main was returned by branch discovery.

## Recruiter scoring

Subjective evidence-weighted scores, each out of 5. After scores describe the
prepared portfolio revision, not a remotely merged repository.

| Dimension | Before | Prepared revision | Why |
| --- | ---: | ---: | --- |
| Technical quality | 2 | 3 | Small implementation now has explicit packet contract |
| Security | 1 | 3 | Credential cleanup and controlled execution; historical artifacts retain metadata |
| Reproducibility | 1 | 2 | Offline demo reproducible; full VM/radio setup still missing |
| Testing | 1 | 4 | 18 meaningful offline tests; no live integration rerun |
| Documentation | 2 | 4 | Evidence limits and actual paths explicit |
| Career relevance | 4 | 4 | Network/SOC fundamentals; no cloud/IAM/compliance implementation |

Best fit: Network Security and Defensive Security/SOC. Secondary: junior Security
Engineering through packet validation/testing. Cloud Security/IAM and GRC are not
established by this project. Feature this repository after privacy review and
publication; its main strengths are packet analysis, DNS trust and honest evidence.

Suggested description: “DNS and Wi-Fi security course labs with Scapy regression
tests, offline packet evidence, and documented DNSSEC/KRACK validation limits.”
Suggested topics: network-security, dns, dnssec, wireshark, scapy, packet-analysis,
cybersecurity-lab. These values describe the standalone portfolio copy; the original fork is untouched.

Future work: recover BIND files; record exact VM/tool versions; a signed-zone
positive/negative validation experiment; full KRACK logs and patched comparator;
sanitized public captures with repeatable checks. No benchmark or production-readiness
claim is supported. License recommendation: defer selection until team rights are clear.

Dependency follow-up: a candidate 2.6.1 pin was flagged during this revision for
GHSA-cq46-m9x9-j8w2. It was replaced with Scapy 2.7.0 and retested. This does not
establish which Scapy version the original team used; no original dependency
manifest recorded it. The workflow now includes a known-advisory dependency check.
