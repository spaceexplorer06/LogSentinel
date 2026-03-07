from scapy.all import sniff, IP, TCP, UDP
import time
import socket
import requests
import numpy as np
from datetime import datetime

API_URL = "http://127.0.0.1:8000/predict"
CAPTURE_WINDOW = 5  # seconds per observation window

packets = []

# ── How many consecutive silent windows before we give up waiting ──────────
# If internet is down we see silence every window — suppress after this many
# consecutive offline windows so we don't flood the dashboard with false evasion alerts.
MAX_OFFLINE_SILENCE = 2   # report first 2 then suppress until traffic resumes
_consecutive_silence = 0  # counter reset on any packet activity

def packet_handler(pkt):
    if IP in pkt:
        packets.append((time.time(), pkt))

def _network_is_up() -> bool:
    """
    Fast connectivity check (~50ms).
    Tries a TCP connect to 8.8.8.8:53 (Google DNS).
    Returns False if internet is genuinely down — meaning silence is NOT evasion.
    """
    try:
        socket.setdefaulttimeout(1)
        socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect(("8.8.8.8", 53))
        return True
    except OSError:
        return False

print("\n🛰️ LogSentinel Traffic Listener STARTED")
print("📡 Capturing packets... run nmap now\n")

while True:
    packets.clear()
    start_time = time.time()

    sniff(timeout=CAPTURE_WINDOW, prn=packet_handler, store=False)

    timestamp = datetime.utcnow().isoformat()
    duration = max(time.time() - start_time, 1e-6)

    # ── SILENCE: no packets captured ──
    if not packets:
        # ── Check if internet is just down — not an evasion attempt ────────
        net_up = _network_is_up()

        if not net_up:
            # Internet is genuinely offline — suppress false positive
            _consecutive_silence += 1
            print(f"[{timestamp}] 🌐 Network offline (no internet) — silence suppressed [×{_consecutive_silence}]")
            # Don't send anything to API — no alert, no event logged
            continue

        # Network IS up but no packets seen — genuine suspicious silence
        _consecutive_silence += 1
        features = [0] * 10
        features[9] = 1.0   # silence_ratio = 1.0 (fully silent window)
        print(f"[{timestamp}] 🕳️ SILENCE detected (network up, no traffic) [×{_consecutive_silence}]")
        try:
            requests.post(API_URL, json={"log": features, "source": "listener"}, timeout=2)
        except Exception:
            pass
        continue

    # ── Packets received — reset silence counter ────────────────────────────
    _consecutive_silence = 0

    # ── Unpack (arrival_time, pkt) tuples ──
    arrival_times = [t for t, _ in packets]
    raw_packets = [p for _, p in packets]

    # ── Feature extraction ──
    dst_ports = set()
    bytes_count = 0
    rst_count = 0
    tcp_count = 0
    tcp_flag_sum = 0

    for pkt in raw_packets:
        bytes_count += len(pkt)

        if TCP in pkt:
            tcp_count += 1
            dst_ports.add(pkt[TCP].dport)
            flags = int(pkt[TCP].flags)
            tcp_flag_sum += flags
            if flags & 0x04:    # RST flag
                rst_count += 1

        elif UDP in pkt:
            dst_ports.add(pkt[UDP].dport)

    packets_per_sec = len(raw_packets) / duration
    bytes_per_sec = bytes_count / duration
    rst_ratio = rst_count / max(tcp_count, 1)

    # ── Real IAT (Inter-Arrival Time) computation ──
    # IAT = time between consecutive packet arrivals (seconds)
    if len(arrival_times) >= 2:
        iats = np.diff(sorted(arrival_times))           # sorted for safety
        mean_iat = float(np.mean(iats))
        std_iat = float(np.std(iats))
    else:
        # Only one packet — IAT is undefined; use window duration as proxy
        mean_iat = float(duration)
        std_iat = 0.0

    # ── Silence ratio: fraction of sub-windows with zero packets ──
    # Divide the capture window into 5 equal sub-slots and count empty ones
    sub_slots = 5
    slot_size = duration / sub_slots
    slot_counts = [0] * sub_slots
    for t in arrival_times:
        slot_idx = min(int((t - start_time) / slot_size), sub_slots - 1)
        slot_counts[slot_idx] += 1
    empty_slots = sum(1 for c in slot_counts if c == 0)
    silence_ratio = empty_slots / sub_slots

    # ── Average TCP flags value (proxy for flag diversity) ──
    avg_tcp_flags = tcp_flag_sum / max(tcp_count, 1)

    # ── Build feature vector (must match FEATURE_NAMES order in api.py) ──
    features = [
        len(raw_packets),       # req_count
        len(dst_ports),         # unique_dst_ports
        bytes_per_sec,          # bytes_per_second
        packets_per_sec,        # packets_per_second
        mean_iat,               # mean_iat       ← now REAL
        std_iat,                # std_iat        ← now REAL
        avg_tcp_flags,          # tcp_flags
        rst_ratio,              # rst_ratio
        duration,               # flow_duration
        silence_ratio,          # silence_ratio  ← now REAL
    ]

    scan_hint = "🚨 POSSIBLE SCAN" if len(dst_ports) > 20 else "✅ NORMAL"

    print(
        f"[{timestamp}] {scan_hint} | "
        f"pkts={len(raw_packets)} | "
        f"ports={len(dst_ports)} | "
        f"pps={packets_per_sec:.1f} | "
        f"rst={rst_ratio:.2f} | "
        f"mean_iat={mean_iat*1000:.1f}ms | "
        f"std_iat={std_iat*1000:.1f}ms | "
        f"silence={silence_ratio:.2f}"
    )

    try:
        resp = requests.post(API_URL, json={"log": features}, timeout=2)
        result = resp.json()
        label = result.get("label", "?")
        attack = result.get("attack_type", "")
        risk = result.get("session_risk_score", 0)
        inc = result.get("incident_id", "")
        if label != "BENIGN":
            print(f"         ⚠️  [{label}] {attack} | risk={risk:.0f} | incident={inc}")
    except Exception as e:
        print("❌ API error:", e)