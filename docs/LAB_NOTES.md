# Lab reproduction boundaries

## DNS

The original report describes four VMs on a VirtualBox Internal Network named
`dns`, with promiscuous observation enabled: lab host .10, resolver .20, client .30,
and authoritative server .40 on 192.168.1.0/24. No bridged adapter is needed.

Missing prerequisites: authoritative/resolver `named.conf` files; unsigned/signed
zone; trust-anchor configuration; exact server versions; DNSSEC switching scripts;
and the original DNS pcap. Do not substitute invented defaults for those artifacts.
The former README's `setup/auth-server`, `setup/resolver`, `attack/dns_poison.py`,
`enable_dnssec.sh` and `disable_dnssec.sh` paths are not supplied.

Acceptance for a future reproduction: record versions and sanitized configs; show
normal resolution, unsigned poisoned answer and resolver cache state; then show
validated signed resolution and rejection of a deliberately invalid response.
Record the trust anchor and validity interval, full `dig` output and resolver logs.
A valid signed response can return the correct address; validation failure itself
may return SERVFAIL. Do not promise every attack test returns the legitimate IP.

## Wi-Fi

The configuration is historical, tied to a specific interface/subnet. Use spare,
owned devices and an isolated lab. Never reuse the old passphrase. Set the correct
regulatory country and check local radio requirements. Neither this revision nor
its CI starts hostapd/dnsmasq, deauthenticates clients or enables IP forwarding.
Avoid bridging the AP to an everyday network and do not collect real credentials.

Before any future lab, record interface/address/service/routing/firewall state.
After it, stop only the processes started for the experiment, restore that recorded
state, remove temporary lab addresses/rules that were added, and verify normal
connectivity. Exact cleanup commands depend on the actual setup; blanket firewall
flushes or service kills are inappropriate.

## KRACK

The external toolkit performs authenticated vulnerability tests. Record its exact
upstream commit, client firmware/supplicant version, wireless driver and cipher.
Use full output and suitable frames to evaluate key/packet-number behavior.
Repeated Message 3 or a BSSID change is insufficient by itself. The supplied
terminal screenshot also displays a hardware-decryption reliability warning and
is partially obscured; it does not display a conclusive successful-vulnerability
result. Do not present the report's illustrative patched/vulnerable log snippets
as newly observed client logs.
