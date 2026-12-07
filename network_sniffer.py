from datetime import datetime
from scapy.all import sniff, wrpcap, IP, TCP, UDP, ICMP, Raw

captured_packets = []
stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
LOG_FILE = "traffic_log.txt"
PCAP_FILE = "captured_traffic.pcap"

def log_to_file(entry):
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(entry + "\n")

def analyze_packet(packet):
    if packet.haslayer(IP):
        captured_packets.append(packet)
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol_name = "OTHER"
        src_port = ""
        dst_port = ""

        if packet.haslayer(TCP):
            protocol_name = "TCP"
            src_port = f":{packet[TCP].sport}"
            dst_port = f":{packet[TCP].dport}"
        elif packet.haslayer(UDP):
            protocol_name = "UDP"
            src_port = f":{packet[UDP].sport}"
            dst_port = f":{packet[UDP].dport}"
        elif packet.haslayer(ICMP):
            protocol_name = "ICMP"

        stats[protocol_name] += 1

        payload_text = "No Payload"
        if packet.haslayer(Raw):
            raw_data = packet[Raw].load
            decoded = raw_data.decode("utf-8", errors="ignore").strip()
            if decoded:
                payload_text = decoded[:80].replace("\n", " ")
            else:
                payload_text = f"Hex: {raw_data[:20].hex()}"

        output = (
            f"{'=' * 60}\n"
            f"[{timestamp}] Protocol: {protocol_name}\n"
            f"Source  : {src_ip}{src_port} -> Target: {dst_ip}{dst_port}\n"
            f"Payload : {payload_text}"
        )

        print(output)
        log_to_file(output)

def start_sniffer():
    print("=== CodeAlpha Advanced Network Sniffer ===")
    print("Filter options: all | tcp | udp | icmp")
    choice = input("Enter protocol filter (or press Enter for all): ").strip().lower()

    bpf_filter = choice if choice in ["tcp", "udp", "icmp"] else ""
    print(f"\n[*] Sniffing started (Filter: {bpf_filter or 'ALL'})... Press Ctrl+C to stop.\n")

    try:
        sniff(filter=bpf_filter, prn=analyze_packet, store=False)
    except KeyboardInterrupt:
        pass
    finally:
        print("\n" + "=" * 60)
        print("[*] Sniffer Stopped. Session Summary:")
        for proto, count in stats.items():
            print(f"    - {proto}: {count} packets")

        if captured_packets:
            wrpcap(PCAP_FILE, captured_packets)
            print(f"\n[+] Logs saved to   : {LOG_FILE}")
            print(f"[+] PCAP saved to   : {PCAP_FILE} (Openable in Wireshark)")

if __name__ == "__main__":
    start_sniffer()
