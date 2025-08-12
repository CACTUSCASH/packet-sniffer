"""
Packet Sniffer
--------------
A basic network packet sniffer implemented in Python that uses raw sockets to capture Ethernet frames.  It parses the Ethernet and IP headers to extract source and destination MAC and IP addresses, then prints a simple summary of each packet.  This tool is intended to demonstrate low‑level packet capture and should be run with root privileges on Unix‑like systems.

Note: Raw sockets require elevated permissions; this script may need to be executed with `sudo`.
"""

import socket
import struct
import sys


def mac_addr(bytes_addr: bytes) -> str:
    """Convert a 6‑byte MAC address to a human‑readable format."""
    return ':'.join(f'{b:02x}' for b in bytes_addr)


def ipv4_addr(addr_bytes: bytes) -> str:
    """Convert a 4‑byte IPv4 address to dotted decimal notation."""
    return '.'.join(str(b) for b in addr_bytes)


def sniff() -> None:
    """Capture packets on the default network interface and print basic info."""
    try:
        conn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    except PermissionError:
        print("[!] Permission denied: try running the sniffer as root.", file=sys.stderr)
        sys.exit(1)

    print("[*] Starting packet capture. Press Ctrl+C to stop.")
    try:
        while True:
            raw_data, addr = conn.recvfrom(65535)
            # Ethernet header is first 14 bytes
            eth_header = raw_data[:14]
            dest_mac, src_mac, proto = struct.unpack('!6s6sH', eth_header)
            dest_mac_str = mac_addr(dest_mac)
            src_mac_str = mac_addr(src_mac)
            eth_proto = socket.htons(proto)

            # Only process IPv4 packets (protocol number 0x0800)
            if eth_proto == 8:
                # IP header starts at byte 14
                ip_header = raw_data[14:34]
                ip_hdr = struct.unpack('!BBHHHBBH4s4s', ip_header)
                version_ihl = ip_hdr[0]
                version = version_ihl >> 4
                ihl = (version_ihl & 0xF) * 4
                ttl = ip_hdr[5]
                proto_ip = ip_hdr[6]
                src_ip = ipv4_addr(ip_hdr[8])
                dest_ip = ipv4_addr(ip_hdr[9])

                print(f"Ethernet: {src_mac_str} -> {dest_mac_str}, IP: {src_ip} -> {dest_ip}, TTL: {ttl}, Protocol: {proto_ip}")
    except KeyboardInterrupt:
        print("\n[*] Stopping capture.")
        conn.close()


if __name__ == '__main__':
    sniff()
