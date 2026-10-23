# Historical Ethernet captures

The two original captures are preserved byte-for-byte: evil-twin-demo.pcap has
1,367 packets and evil-twin-lab-capture.pcap has 421. Both have Ethernet linktype 1
and no EAPOL frames. Neither proves KRACK key reinstallation. They contain device
and browsing metadata: keep this import private pending publication review.

Use python tools/offline.py capture with these paths from the repository root.
The aggregate output omits payloads, DNS names and IP/MAC identifiers. Exact hashes
and counts are recorded in ../../docs/capture-summary.json.
