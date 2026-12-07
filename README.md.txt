# Basic Network Sniffer - CodeAlpha Cyber Security Internship

## Overview
A lightweight Python-based network packet sniffer built using **Scapy**. This tool captures live IPv4 network traffic, inspects packet headers, identifies underlying protocols, and extracts human-readable payload data[cite: 1].

## Features
- **Live Packet Capture:** Captures real-time network traffic without exhausting system memory (`store=False`).
- **Header Analysis:** Extracts Source IP, Destination IP, Source Port, and Destination Port[cite: 1].
- **Protocol Identification:** Recognizes TCP, UDP, and ICMP packets[cite: 1].
- **Payload Inspection:** Decodes raw byte payloads into readable text (with fallback to hex)[cite: 1].

## Prerequisites
- Python 3.x
- `scapy` library (`pip install scapy`)
- **Windows Only:** [Npcap](https://npcap.com/) installed in WinPcap API-compatible mode.
- Administrator / Root privileges to access network interfaces.

## Usage
```bash
# Linux / macOS
sudo python3 sniffer.py

# Windows (Run terminal as Administrator)
python sniffer.py