# Evidence guide and security interpretation

[README](../README.md) · [Demo](DEMO.md) · [Original review](REVIEW.md) · [Reproduction gaps](LAB_NOTES.md)

## What each claim means

| Claim | Available support | Boundary |
| --- | --- | --- |
| Constructs a response with matching transaction ID/source port | Current code and wire-round-trip tests | Does not establish resolver acceptance |
| Historical DNS cache poisoning observed | DNS report and cache screenshot | Historical observation; missing DNS pcap/configuration prevents independent replay |
| Historical signed/validated DNS answer | Report/screenshot previously reviewed for `ad` and RRSIG | Full zone, key, resolver/trust setup and exact versions are absent |
| Supplied Evil Twin captures contain DNS/DHCP/TCP traffic | Both PCAPs decoded again; hashes/counts match recorded summary | Ethernet traffic does not establish the full AP/client/radio behavior |
| Repeated handshake Message 3 shown | Historical KRACK screenshot, as documented in the earlier review | Retransmission alone is not key/nonce reuse proof |
| Client confirmed vulnerable / patched comparison completed | Stronger report claims and illustrative log snippets | Not independently established by the supplied full logs or packet evidence |

Fresh results are in [TESTING.md](TESTING.md). The original [VALIDATION.md](VALIDATION.md) and [REVIEW.md](REVIEW.md) remain dated historical review records. The reports and screenshots were not recreated in this presentation pass.

## DNSSEC

DNSSEC authenticates DNS data through a valid trust path. Merely enabling a setting, seeing an RRSIG, or building an A response does not prove that path. A private historical zone needs an appropriate trust anchor and valid signing interval. Bogus data may produce SERVFAIL; it need not return the legitimate address. A future reproduction needs complete `dig` output, resolver logs, sanitized zone/configuration and positive/negative cases. The screenshot's `dig` 9.18.39 Ubuntu package does not establish every BIND server's version.

## Rogue AP and KRACK

For a WPA2-PSK/CCMP AP, compatible authentication includes possession of the shared key. Matching an SSID alone does not guarantee association. AP control does not automatically decrypt HTTPS application content.

The KRACK material uses Mathy Vanhoef's external client-test toolkit, which is not implemented here. The earlier review records a partially obscured terminal screenshot and hardware-decryption reliability warning. A repeated Message 3 or BSSID change is insufficient to conclude successful key reinstallation. Exact toolkit commit, firmware/supplicant/driver/cipher versions, full output and appropriate frame evidence are required. The report's illustrative patched/vulnerable snippets are not newly observed machine logs.

## Privacy, credentials, and attribution

Historical captures/reports retain device identifiers and browsing metadata. The aggregate summarizer reduces output disclosure; it does not sanitize source PCAPs. Keep this copy private until rights and privacy are reviewed. The original hostapd passphrase was removed from the tracked template and redacted from PDF page 3 of the portfolio report derivative. If reused, the owner must rotate it; no credential was used/tested here, and no revocation is claimed.

The reports name Omar Ganna, Ahmed Abdeen, and Mohamed Mansour. Provenance associates repository imports/README work with Omar and KRACK imports with Ahmed, but imports do not establish sole implementation or experiment authorship. Later regression/tooling work was AI-assisted. [Provenance and licensing](PROVENANCE.md) preserve these distinctions. No new license is assigned.

## Further reading

These existing project references are retained for further study, not treated as newly executed validation:

- [BIND DNSSEC guide](https://bind9.readthedocs.io/en/stable/dnssec-guide.html)
- [Scapy documentation](https://scapy.readthedocs.io/)
- [Original KRACK research](https://www.krackattacks.com/)
- [External client-test toolkit](https://github.com/vanhoefm/krackattacks-scripts)

This is an educational lab, not a production DNS service, scanner, authentication system, cloud deployment, validated detector, or compliance certification.
