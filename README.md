# PRODIGY_CS_05

# Packet Sniffer Tool
A lightweight command-line packet sniffer built with Scapy for capturing and analyzing live network traffic. It displays source/destination IP addresses, protocol details (TCP/UDP/ICMP/ARP/IPv6), ports with common service names resolved, TCP flags, and PCAP export for further analysis in tools like Wireshark

# OPTIONS
Flag	Description
-i, --interface	Network interface to sniff on (default: system default)
-f, --filter	BPF filter expression, e.g. "tcp port 80" or "host 192.168.1.1"
-c, --count	Number of packets to capture (0 = infinite, stop with Ctrl+C)
-o, --output	Save captured packets to a .pcap file
--no-payload	Suppress the hex/ASCII payload dump
