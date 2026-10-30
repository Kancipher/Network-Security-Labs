# Tests and dated validation

[README](../README.md) · [Setup](SETUP.md) · [Demo](DEMO.md)

## Run existing checks

From the repository root, after installing `requirements.txt`:

```bash
python tools/offline.py test
python tools/offline.py demo
python -m compileall -q DNS-project tools tests
python -m pip install pip-audit==2.10.1
python -m pip_audit --no-deps --disable-pip -r requirements.txt
```

The runner uses the real Scapy implementation for packet decoding/serialization, while disabling interface/route discovery for offline operation. The live-path tests mock capture/send. No lab networking is configured by these commands.

## Presentation pass — 30 October 2026

Current implementation: `15be7c906c0507d1b603dc2a9a98b78c9c36c421`. Text source was recovered from GitHub file views; both PCAPs were downloaded from their current file views. Environment: Linux, Python 3.12.14, Scapy 2.7.0, pip-audit 2.10.1, isolated virtual environment.

| Executed check | Result | Scope |
| --- | --- | --- |
| Existing offline test suite | 18 passed, 0 failed | No live DNS or radio validation |
| Synthetic DNS demo | Exit 0; ID 1234, UDP destination 42000, answer .10 | Packet construction/byte round-trip only |
| Both supplied captures | Complete hashes/counts exactly match `capture-summary.json` | 1,367 and 421 Ethernet packets; historical contents |
| Python compilation | Exit 0 | Syntax/bytecode check |
| Declared dependency audit | Exit 0; zero known findings for pinned Scapy 2.7.0 | Does not scan historical BIND, AP, OS or toolkit installations |

The tests cover response fields after byte round-trip, case-insensitive exact names, wrong endpoints/ports/opcodes/types/classes, fragments, missing/multiple/inconsistent questions, safe import/default demo, CLI bounds, mocked live callback/permission failure, synthetic capture counts, output-identifier omission, and invalid/missing files.

The known-advisory result describes the scan date, not a security guarantee. Existing `dependency-audit-initial.json` and `dependency-audit.json` are historical records; this pass does not overwrite them. [Original validation](VALIDATION.md) records the earlier dependency follow-up and baseline regression probes.

## Existing CI and remaining limits

The [workflow](../.github/workflows/offline-checks.yml) runs offline tests/demo/compilation and a declared-dependency audit on push, PR and manual dispatch with read-only repository permissions. Inspect the current PR's actual results; a workflow file alone is not evidence of a passing run. No workflow or test implementation was changed during this presentation pass.

Missing BIND configuration/signing/trust artifacts prevent complete DNSSEC reproduction. Wi-Fi device/AP behavior, KRACK client vulnerability, exact historical toolchain versions, and full positive/negative comparisons remain unverified. The capture counts do not prove a handshake, decryption, device identity, or attack success. No throughput/accuracy benchmark or production-readiness claim is supported.

For contributions, use an improvement branch and PR, rerun the commands above, keep private identifiers/credentials out of new fixtures, and record new observations separately from original reports. Future live-lab prerequisites, acceptance criteria and cleanup boundaries remain in [LAB_NOTES.md](LAB_NOTES.md).
