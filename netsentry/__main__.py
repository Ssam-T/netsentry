"""Command line entry point: python -m netsentry (--pcap FILE | --iface NAME)"""
import argparse
import json

from scapy.all import PcapReader, sniff

from .detectors import default_detectors


def main():
    parser = argparse.ArgumentParser(prog="netsentry")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--pcap", help="analyse a capture file")
    source.add_argument("--iface", help="sniff a live interface (needs root)")
    parser.add_argument("--json", metavar="FILE", help="also save alerts as JSON lines")
    args = parser.parse_args()

    detectors = default_detectors()
    out = open(args.json, "a") if args.json else None

    def handle(pkt):
        for detector in detectors:
            for a in detector.process(pkt):
                print(f"[{a['severity'].upper()}] {a['rule']} from {a['source']}: {a['detail']}")
                if out:
                    out.write(json.dumps(a) + "\n")   # one JSON object per line, easy to ship to a SIEM
                    out.flush()

    if args.pcap:
        with PcapReader(args.pcap) as packets:     # reads one packet at a time
            for pkt in packets:
                handle(pkt)
    else:
        sniff(iface=args.iface, prn=handle, store=False)   # store=False saves memory
    if out:
        out.close()


if __name__ == "__main__":
    main()