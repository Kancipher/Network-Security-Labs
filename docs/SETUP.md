# Setup and execution paths

[README](../README.md) · [Demo](DEMO.md) · [Tests](TESTING.md)

## Offline requirements

Use Python 3.12 and the pinned `scapy==2.7.0` in `requirements.txt`. Obtain a checkout with access to this private repository. From its root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python tools/offline.py demo
python tools/offline.py test
```

On Windows PowerShell, replace the activation command with:

```powershell
.venv\Scripts\Activate.ps1
```

The recorded execution is Linux/Python 3.12. The PowerShell activation alternative is standard setup guidance, not a claim of a Windows validation run. Offline demos/tests require neither root nor BIND, hostapd, a wireless adapter, or a configured VM network.

`tools/offline.py` disables Scapy interface/route discovery during import, including interface reloads that can otherwise open Netlink sockets. Its actions are `demo`, `test`, and `capture`; it offers no live mode and changes no host network configuration.

## Analyze supplied captures

```bash
python tools/offline.py capture \
  EvilTwin-project/Wireshark/evil-twin-demo.pcap \
  EvilTwin-project/Wireshark/evil-twin-lab-capture.pcap
```

Pass at least one readable Ethernet-linktype-1 PCAP. The program prints JSON counts/hash and exits with failure for missing, invalid, or unsupported files. No capture paths are accepted with `demo` or `test`. See [output interpretation](DEMO.md).

## Historical live-lab boundary

The supported quick start is the offline path above. A complete DNS experiment also needs the missing authoritative/resolver BIND configuration, unsigned/signed zone, trust anchor, exact versions, DNSSEC switching scripts, and original DNS capture. [LAB_NOTES.md](LAB_NOTES.md) records these gaps and future acceptance criteria. Do not invent those missing artifacts or disable validation on a normal resolver.

The original four-VM topology used a VirtualBox Internal Network named `dns`, on 192.168.1.0/24: lab host .10, resolver .20, client .30, authoritative server .40. This is historical topology, not automatically provisioned infrastructure. Private addressing alone does not prove isolation.

For an already prepared, authorized isolated network, the existing DNS entry point requires explicit live opt-in, an interface, and a bounded capture timeout:

```bash
sudo .venv/bin/python DNS-project/attack_script.py --live --interface eth0 --timeout 60
```

Replace `eth0` with the actual isolated interface and verify the resolver route. The timeout must be 1–300 seconds. Scapy's layer-3 send uses the host route table; the script does not configure routing, BIND, DNSSEC, bridges, or NAT. No live command was executed in this presentation pass.

The Wi-Fi files are historical templates, not a complete runnable AP setup. Copy `EvilTwin-project/Setup/hostapd.conf` to an ignored `hostapd.local.conf`, then supply the actual regulatory country, owned lab interface, and unique local-only passphrase. The tracked file intentionally lacks country/key settings. dnsmasq remains bound to the historical interface/subnet. No AP, deauthentication, forwarding, or firewall change is performed by the offline runner/CI.

Before a future radio lab, record interface/service/address/routing/firewall state and use spare owned devices. Restore only changes made for that experiment. Avoid blanket firewall flushes, indiscriminate service kills, and real credential collection. Full reproduction and cleanup prerequisites are in [lab notes](LAB_NOTES.md).
