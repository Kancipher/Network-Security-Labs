"""Run offline checks without Scapy interface/route discovery."""
import argparse
import json
import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("test", "demo", "capture"))
    parser.add_argument("paths", nargs="*", type=Path)
    args = parser.parse_args()
    if args.action == "capture" and not args.paths:
        parser.error("capture requires at least one pcap path")
    if args.action != "capture" and args.paths:
        parser.error("paths are only accepted for capture")
    from scapy.config import conf
    from scapy.interfaces import NetworkInterfaceDict
    conf.route_autoload = False
    conf.route6_autoload = False
    # Scapy normally opens Netlink sockets during import on Linux. This
    # process performs file/byte operations only, including on restricted CI.
    with patch.object(NetworkInterfaceDict, "reload"):
        from scapy.layers import dhcp, dns, eap, inet, l2  # noqa: F401
        import scapy.sendrecv  # noqa: F401
    sys.path.insert(0, str(ROOT))
    if args.action == "test":
        suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"))
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    if args.action == "demo":
        runpy.run_path(str(ROOT / "DNS-project" / "attack_script.py"))["demo"]()
        return 0
    from tools.summarize_capture import summarize
    from scapy.error import Scapy_Exception
    try:
        print(json.dumps([summarize(p) for p in args.paths], indent=2))
    except (OSError, ValueError, Scapy_Exception) as error:
        parser.exit(1, f"Capture analysis failed: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
