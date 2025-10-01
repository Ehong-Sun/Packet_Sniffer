from scapy.all import *
from collections import defaultdict
from datetime import datetime

ip_to_calls = defaultdict(list)

# Simple packet sniffer
def packet_callback(packet):
    """Process each captured packet"""
    # 👀 Check if it has IP layer
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        now = datetime.now()
        ip_to_calls[src_ip].append((packet[IP].sport, now))

        one_min = now - timedelta(minutes=1)

        ip_to_calls[src_ip] = [(ip, time) for ip, time in ip_to_calls[src_ip] if time > one_min]

        all_ips = set(ip for ip, _ in ip_to_calls[src_ip])

        if len(all_ips) > 10:
            print(f"🚨 Suspicious activity from {src_ip}")

        # 🎨 Color-code different protocols
        if TCP in packet:
            print(f"🔵 TCP: {src_ip} → {dst_ip}")
        elif UDP in packet:
            print(f"🟢 UDP: {src_ip} → {dst_ip}")
        elif ICMP in packet:
            print(f"🟡 ICMP: {src_ip} → {dst_ip}")

# 🚀 Start sniffing (captures 10 packets)
print("🎬 Starting packet capture...")
try:
    sniff(prn=packet_callback, count=10, store=0)
except KeyboardInterrupt:
    print("\n👋 Stopping capture...")