from scapy.all import *
from collections import defaultdict
from datetime import datetime

ip_to_calls = defaultdict(list)
ip_to_syn = defaultdict(int)
ip_to_conn = defaultdict(int)
conn_to_status = defaultdict(str)

# Simple packet sniffer
def packet_callback(packet):
    """Process each captured packet"""
    # 👀 Check if it has IP layer
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        now = datetime.now()
        one_min = now - timedelta(minutes=1)
        conn = (src_ip, dst_ip, packet[IP].sport, packet[IP].dport)
        if TCP in packet:
            flags = packet[TCP].flags

            if flags == "S":
                ip_to_syn[src_ip] += 1
                conn_to_status[conn] = "SYN_SENT"
            elif flags in ["FA", "PA"]:
                if conn_to_status[conn] == "SYN_SENT":
                    ip_to_conn[src_ip] += 1
                    conn_to_status[conn] = "ESTABLISHED"

        ip_to_calls[src_ip].append((packet[IP].sport, now))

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
    sniff(prn=packet_callback, count=200, store=0)
except KeyboardInterrupt:
    print("\n👋 Stopping capture...")

for ip in ip_to_syn:
    syn_packets = ip_to_syn[ip]
    established_packets = ip_to_conn[ip]
    ratio = syn_packets / max(established_packets, 1)
    if syn_packets > 100:
     if ratio >= 10:
        print(f"🚨 Likely SYN flood from {ip} with ratio {ratio}")
    if ratio >= 5:
        print(f"⚠️ Suspicious activity from {ip} with ratio {ratio}")
    if ratio <= 3:
        print(f"✅ Normal activity from {ip} with ratio {ratio}")
