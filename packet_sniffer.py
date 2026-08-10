#!/usr/bin/env python3
"""
Packet Sniffer Tool
====================
Captures and analyzes live network traffic, displaying source/destination
IP addresses, protocol information, ports, and payload data.

Requirements:
    pip install scapy

Usage:
    sudo python3 packet_sniffer.py                      # sniff on default interface
    sudo python3 packet_sniffer.py -i eth0               # sniff on specific interface
    sudo python3 packet_sniffer.py -f "tcp port 80"       # apply a BPF filter
    sudo python3 packet_sniffer.py -c 100                 # stop after 100 packets
    sudo python3 packet_sniffer.py -o capture.pcap        # save capture to a pcap file
    sudo python3 packet_sniffer.py --no-payload           # hide raw payload bytes

Note: Capturing packets requires elevated privileges (root/Administrator) and
is intended for use on networks and systems you own or are authorized to monitor.
"""

import argparse
import datetime
import sys

try:
    from scapy.all import (
        sniff, wrpcap, Ether, IP, IPv6, TCP, UDP, ICMP, ARP, Raw, conf
    )
except ImportError:
    print("[!] Scapy is not installed. Install it with: pip install scapy")
    sys.exit(1)


# ----------------------------------------------------------------------
# Formatting helpers
# ----------------------------------------------------------------------

PROTO_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}

COMMON_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    123: "NTP", 143: "IMAP", 161: "SNMP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 8080: "HTTP-ALT",
}


def port_label(port):
    name = COMMON_PORTS.get(port)
    return f"{port} ({name})" if name else str(port)


def hexdump(data: bytes, max_bytes: int = 128) -> str:
    """Render bytes as a classic hex + ASCII dump, truncated for readability."""
    data = data[:max_bytes]
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"    {i:04x}  {hex_part:<47}  {ascii_part}")
    return "\n".join(lines)


# ----------------------------------------------------------------------
# Core packet handler
# ----------------------------------------------------------------------

class SnifferStats:
    def __init__(self):
        self.total = 0
        self.by_proto = {}

    def record(self, proto):
        self.total += 1
        self.by_proto[proto] = self.by_proto.get(proto, 0) + 1

    def summary(self):
        lines = [f"Total packets captured: {self.total}"]
        for proto, count in sorted(self.by_proto.items(), key=lambda x: -x[1]):
            lines.append(f"  {proto:<8} {count}")
        return "\n".join(lines)


def make_handler(show_payload: bool, stats: SnifferStats):
    def handle(pkt):
        timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]

        src_ip = dst_ip = None
        proto_name = "OTHER"
        detail = ""

        if pkt.haslayer(IP):
            ip_layer = pkt[IP]
            src_ip, dst_ip = ip_layer.src, ip_layer.dst
            proto_name = PROTO_NAMES.get(ip_layer.proto, f"IP-{ip_layer.proto}")
        elif pkt.haslayer(IPv6):
            ip_layer = pkt[IPv6]
            src_ip, dst_ip = ip_layer.src, ip_layer.dst
            proto_name = "IPv6"
        elif pkt.haslayer(ARP):
            arp = pkt[ARP]
            src_ip, dst_ip = arp.psrc, arp.pdst
            proto_name = "ARP"
            detail = f"op={'request' if arp.op == 1 else 'reply'}"

        if pkt.haslayer(TCP):
            proto_name = "TCP"
            t = pkt[TCP]
            flags = t.sprintf("%TCP.flags%")
            detail = f"{port_label(t.sport)} -> {port_label(t.dport)}  flags={flags}"
        elif pkt.haslayer(UDP):
            proto_name = "UDP"
            u = pkt[UDP]
            detail = f"{port_label(u.sport)} -> {port_label(u.dport)}"
        elif pkt.haslayer(ICMP):
            proto_name = "ICMP"
            ic = pkt[ICMP]
            detail = f"type={ic.type} code={ic.code}"

        stats.record(proto_name)

        header = f"[{timestamp}] #{stats.total:<5} {proto_name:<6}"
        if src_ip and dst_ip:
            header += f"  {src_ip:>15} -> {dst_ip:<15}"
        if detail:
            header += f"  {detail}"
        print(header)

        if show_payload and pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)
            print(hexdump(payload))
            print()

    return handle


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------

def parse_args():
    parser = argparse.ArgumentParser(
        description="Capture and analyze live network packets."
    )
    parser.add_argument("-i", "--interface", default=None,
                         help="Network interface to sniff on (default: scapy's default)")
    parser.add_argument("-f", "--filter", default="",
                         help='BPF filter, e.g. "tcp port 80" or "host 192.168.1.1"')
    parser.add_argument("-c", "--count", type=int, default=0,
                         help="Number of packets to capture (0 = infinite, stop with Ctrl+C)")
    parser.add_argument("-o", "--output", default=None,
                         help="Save captured packets to a pcap file")
    parser.add_argument("--no-payload", action="store_true",
                         help="Don't print raw payload hex/ASCII dump")
    return parser.parse_args()


def main():
    args = parse_args()
    stats = SnifferStats()
    handler = make_handler(show_payload=not args.no_payload, stats=stats)

    iface = args.interface or conf.iface
    print(f"[*] Starting capture on interface: {iface}")
    if args.filter:
        print(f"[*] BPF filter: {args.filter}")
    print(f"[*] Press Ctrl+C to stop.\n")

    try:
        packets = sniff(
            iface=args.interface,
            filter=args.filter or None,
            prn=handler,
            count=args.count if args.count > 0 else 0,
            store=bool(args.output),
        )
    except PermissionError:
        print("[!] Permission denied. Try running with sudo/administrator privileges.")
        sys.exit(1)
    except KeyboardInterrupt:
        pass

    print("\n" + "-" * 50)
    print(stats.summary())

    if args.output and 'packets' in locals() and packets:
        wrpcap(args.output, packets)
        print(f"\n[*] Saved {len(packets)} packets to {args.output}")


if __name__ == "__main__":
    main()
