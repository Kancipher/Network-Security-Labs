# Verification record — October 23, 2026

Environment: Linux container, Python 3.12, Scapy 2.7.0. Interface/route discovery
was disabled by the offline runner because Netlink sockets are denied here.
Packet decoding/serialization used the real Scapy implementation. Capture and send
were mocked only for import/live-path tests; no live network attack was executed.

| Check | Observed result | Boundary |
| --- | --- | --- |
| `python tools/offline.py test` | 18 tests passed | Offline behavior, not BIND/DNSSEC or radio validation |
| `python tools/offline.py demo` | ID 1234, UDP destination 42000, answer .10 | Synthetic exchange only |
| Both supplied captures | 1,367 and 421 Ethernet packets decoded | Historical files; exact SHA/counts in capture-summary.json |
| PDF passphrase redaction | Removed line checked in extracted text and rendered page | Original source archive unchanged |

The tests cover correct response fields after a byte round-trip, exact/case-aware
question handling, wrong flows, wrong ports/opcodes/types/classes, fragments,
missing/multiple questions, invalid counts, safe import/default demo, CLI bounds,
mocked live callback and permission failure, synthetic capture counts, identifier
omission, and invalid/missing files.

Baseline regression probes, with sniff/send mocked, established: import started
capture; `notwww.target.local.` matched; AAAA questions matched; UDP port 999
matched; and a missing question raised IndexError. Those cases are now rejected
or handled without capture side effects.

The local record above was prepared before repository publication. Hosted checks
run independently after import; inspect the latest GitHub Actions run and PR checks.
A local test pass alone does not establish a successful remote build.

## Dependency advisory check

The initial candidate Scapy 2.6.1 pin was audited with pip-audit 2.10.1 and flagged
GHSA-cq46-m9x9-j8w2, involving unsafe loading of interactive session files. This
repository does not use session loading. The prepared dependency was upgraded to
2.7.0, where the advisory says that feature was removed. The entire suite was
rerun on 2.7.0. The initial audit is retained in dependency-audit-initial.json;
the final audit is dependency-audit.json. An advisory scan covers known database
entries for the pinned dependency; it is not a security guarantee.

Primary advisory:
https://github.com/secdev/scapy/security/advisories/GHSA-cq46-m9x9-j8w2

Final advisory result: **no known vulnerabilities found** for pinned Scapy 2.7.0
using pip-audit 2.10.1 on October 23, 2026. The final 18-test suite passed on 2.7.0,
and both capture summaries reproduced unchanged. This scan covers the declared
Python dependency only, not historical BIND/hostapd/tool installations or Packet Tracer.
