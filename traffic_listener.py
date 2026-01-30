from scapy.all import sniff, IP, TCP, UDP
import time
import requests
import numpy as np
from datetime import datetime

API_URL = "http://127.0.0.1:8000/predict"
CAPTURE_WINDOW = 5  # seconds

packets = []

def packet_handler(pkt):
    if IP in pkt:
        packets.append(pkt)

print("\n🛰️ LogSentinel Traffic Listener STARTED")
print("📡 Capturing packets... run nmap now\n")

while True:
    packets.clear()
    start_time = time.time()

    sniff(timeout=CAPTURE_WINDOW, prn=packet_handler, store=False)

    timestamp = datetime.utcnow().isoformat()
    duration = max(time.time() - start_time, 1e-6)

    if not packets:
        features = [0] * 10
        print(f"[{timestamp}] 🕳️ SILENCE detected (no packets)")
        try:
            requests.post(API_URL, json={"log": features}, timeout=2)
        except:
            pass
        continue

    dst_ports = set()
    bytes_count = 0
    rst_count = 0
    tcp_count = 0

    for pkt in packets:
        bytes_count += len(pkt)

        if TCP in pkt:
            tcp_count += 1
            dst_ports.add(pkt[TCP].dport)
            if pkt[TCP].flags & 0x04:  # RST flag
                rst_count += 1

        if UDP in pkt:
            dst_ports.add(pkt[UDP].dport)

    packets_per_sec = len(packets) / duration
    bytes_per_sec = bytes_count / duration
    rst_ratio = rst_count / max(tcp_count, 1)

    features = [
        len(packets),                 
        len(dst_ports),               
        bytes_per_sec,               
        packets_per_sec,             
        0.01,                       
        0.005,                       
        tcp_count,                   
        rst_ratio,                    
        duration,                    
        0.0                           
    ]

    scan_hint = "🚨 POSSIBLE SCAN" if len(dst_ports) > 20 else "✅ NORMAL"

    print(
        f"[{timestamp}] {scan_hint} | "
        f"pkts={len(packets)} | "
        f"ports={len(dst_ports)} | "
        f"pps={packets_per_sec:.1f} | "
        f"rst_ratio={rst_ratio:.2f}"
    )

    try:
        requests.post(API_URL, json={"log": features}, timeout=2)
    except Exception as e:
        print("❌ API error:", e)
