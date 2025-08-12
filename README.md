# Packet Sniffer

A basic packet sniffer written in Python that captures raw Ethernet frames and parses the Ethernet and IPv4 headers to display source and destination MAC/IP addresses.  It demonstrates how raw sockets can be used for low‑level network analysis.

## Features

- **Raw socket capture:** Uses `socket.AF_PACKET` and `SOCK_RAW` to capture packets on the host’s network interface.
- **Header parsing:** Extracts and prints source/destination MAC addresses, source/destination IPv4 addresses, TTL and protocol number from each packet.
- **Continuous monitoring:** Runs in an infinite loop until interrupted with Ctrl+C.

## Usage

This script must be run with root privileges on Unix‑like operating systems because raw sockets require elevated permissions.  On Linux, execute:

```bash
sudo python3 packet_sniffer.py
```

The sniffer will start capturing packets and print a summary for each IPv4 packet it sees.  Press `Ctrl+C` to stop.

## Disclaimer

This tool is intended for educational use.  Monitoring network traffic without authorization may violate privacy laws or network policies.  Use this script only on networks you own or have explicit permission to analyze.
