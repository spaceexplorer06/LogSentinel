"""
LogSentinel Windows Agent
--------------------------
Runs on your Windows laptop and continuously ships real network
traffic features to your LogSentinel cloud instance on Railway.

HOW TO RUN:
    pip install psutil requests
    python logsentinel_agent.py

WHAT IT DOES:
    - Patches Python's DNS so the Railway hostname resolves (bypasses
      the Windows DNS cache bug we found earlier)
    - Samples your real network traffic every 5 seconds
    - Computes the 10 features LogSentinel expects
    - POSTs them to your Railway API /predict endpoint
    - Shows live color-coded results in the console
    - Your Telegram alerts fire automatically via the cloud API
"""

import time
import socket
import requests
import psutil
import statistics
import sys
from datetime import datetime

# ─────────────────────────────────────────────
#  CONFIG
# ─────────────────────────────────────────────
API_URL      = "https://logsentineldeploy-production.up.railway.app/predict"
SOURCE_IP    = None   # None = auto-detect your LAN IP
INTERVAL_SEC = 5      # seconds between samples
VERBOSE      = True   # show MITRE + AI explanation on attacks

# Railway IP confirmed working via curl --resolve earlier
RAILWAY_IP = "66.33.22.4"
HOSTNAME   = "logsentineldeploy-production.up.railway.app"

# ─────────────────────────────────────────────
#  DNS BYPASS
#  Patches socket.getaddrinfo at the Python level
#  so urllib3/requests hits the known IP directly
#  without going through the broken Windows DNS.
# ─────────────────────────────────────────────
_orig_getaddrinfo = socket.getaddrinfo

def _patched_getaddrinfo(host, port, *args, **kwargs):
    if host == HOSTNAME:
        host = RAILWAY_IP
    return _orig_getaddrinfo(host, port, *args, **kwargs)

socket.getaddrinfo = _patched_getaddrinfo   # patch applied before any requests


# ─────────────────────────────────────────────
#  AUTO-DETECT LOCAL IP
# ─────────────────────────────────────────────
def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "unknown"


# ─────────────────────────────────────────────
#  NETWORK SAMPLER
#  Reads psutil counters, computes per-second
#  deltas and connection metadata
# ─────────────────────────────────────────────
class NetworkSampler:
    def __init__(self):
        self._prev      = psutil.net_io_counters()
        self._prev_time = time.time()
        self._pps_history = []

    def sample(self) -> dict:
        now   = time.time()
        curr  = psutil.net_io_counters()
        delta = max(now - self._prev_time, 0.001)

        bytes_per_second = (
            curr.bytes_sent + curr.bytes_recv -
            self._prev.bytes_sent - self._prev.bytes_recv
        ) / delta

        packets_per_second = (
            curr.packets_sent + curr.packets_recv -
            self._prev.packets_sent - self._prev.packets_recv
        ) / delta

        try:
            conns            = psutil.net_connections(kind="inet")
            active_conns     = len(conns)
            dst_ports        = {c.raddr.port for c in conns
                                if c.raddr and c.status == "ESTABLISHED"}
            unique_dst_ports = len(dst_ports)
            rst_like         = len([c for c in conns
                                    if c.status in ("TIME_WAIT", "CLOSE_WAIT")])
            rst_ratio        = rst_like / max(active_conns, 1)
        except Exception:
            active_conns     = 0
            unique_dst_ports = 0
            rst_ratio        = 0.0

        mean_iat = 1.0 / max(packets_per_second, 1.0)
        self._pps_history.append(packets_per_second)
        if len(self._pps_history) > 10:
            self._pps_history.pop(0)
        std_iat = (statistics.stdev(self._pps_history)
                   if len(self._pps_history) > 1 else 0.0)

        is_silent     = bytes_per_second < 200 and packets_per_second < 1.0
        silence_ratio = 1.0 if is_silent else 0.0
        tcp_flags     = min(unique_dst_ports / max(packets_per_second, 1), 10.0)

        self._prev      = curr
        self._prev_time = now

        return {
            "features": [
                float(active_conns),        # req_count
                float(unique_dst_ports),    # unique_dst_ports
                float(bytes_per_second),    # bytes_per_second
                float(packets_per_second),  # packets_per_second
                float(mean_iat),            # mean_iat
                float(std_iat),             # std_iat
                float(tcp_flags),           # tcp_flags
                float(rst_ratio),           # rst_ratio
                float(delta),               # flow_duration
                float(silence_ratio),       # silence_ratio
            ],
            "meta": {
                "bytes_per_second":   round(bytes_per_second, 1),
                "packets_per_second": round(packets_per_second, 2),
                "unique_dst_ports":   unique_dst_ports,
                "active_connections": active_conns,
                "rst_ratio":          round(rst_ratio, 3),
                "is_silent":          is_silent,
            }
        }


# ─────────────────────────────────────────────
#  HTTP SENDER
#  DNS is already patched above — just use
#  requests normally, it will hit the right IP.
# ─────────────────────────────────────────────
def send_to_cloud(features: list, source_ip: str):
    payload = {"log": features, "source": source_ip}
    try:
        resp = requests.post(API_URL, json=payload, timeout=10)
        resp.raise_for_status()
        return resp.json()
    except Exception as e:
        print(f"[SEND ERROR] {e}")
        return None


# ─────────────────────────────────────────────
#  DISPLAY
# ─────────────────────────────────────────────
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
RESET  = "\033[0m"

def print_result(result: dict, meta: dict):
    label      = result.get("label", "?")
    atk_type   = result.get("attack_type", "")
    confidence = result.get("confidence", 0)
    risk       = result.get("session_risk_score", 0)
    kill_chain = result.get("kill_chain_stage", "")
    anomaly    = result.get("anomaly_score", 0)
    ts         = datetime.now().strftime("%H:%M:%S")

    color = RED if label == "ATTACK" else (YELLOW if label == "SILENCE" else GREEN)
    print(f"\n[{ts}] {color}► {label}{RESET}", end="")
    if atk_type:   print(f"  |  {atk_type}", end="")
    if kill_chain: print(f"  |  {kill_chain}", end="")
    print(f"  |  Conf:{confidence:.0f}%  Risk:{risk:.1f}  Anomaly:{anomaly:.4f}")
    print(f"         {meta['bytes_per_second']:.0f} B/s  "
          f"{meta['packets_per_second']:.1f} pps  "
          f"{meta['unique_dst_ports']} dst_ports"
          f"{'  [SILENT]' if meta['is_silent'] else ''}")

    if VERBOSE and label == "ATTACK":
        for m in result.get("mitre_attack", []):
            print(f"         MITRE: {m.get('tactic')} / "
                  f"{m.get('technique')} — {m.get('name')}")
        llm = result.get("llm_explanation", "")
        if llm:
            print(f"         AI: {str(llm)[:120]}")


# ─────────────────────────────────────────────
#  MAIN LOOP
# ─────────────────────────────────────────────
def main():
    source_ip = SOURCE_IP or get_local_ip()
    sampler   = NetworkSampler()

    print("=" * 60)
    print("  LogSentinel Windows Agent")
    print("=" * 60)
    print(f"  Cloud API  : {API_URL}")
    print(f"  Source IP  : {source_ip}")
    print(f"  Interval   : {INTERVAL_SEC}s")
    print(f"  DNS patch  : {HOSTNAME} -> {RAILWAY_IP}")
    print("=" * 60)
    print("  Sampling network traffic and shipping to cloud...")
    print("  Press Ctrl+C to stop\n")

    # Warm-up: first sample has no delta, discard it
    sampler.sample()
    time.sleep(INTERVAL_SEC)

    stats = {"sent": 0, "attacks": 0, "errors": 0}

    while True:
        try:
            data   = sampler.sample()
            result = send_to_cloud(data["features"], source_ip)
            stats["sent"] += 1

            if result:
                if result.get("label") == "ATTACK":
                    stats["attacks"] += 1
                print_result(result, data["meta"])
            else:
                stats["errors"] += 1
                print(f"[{datetime.now().strftime('%H:%M:%S')}]"
                      f" X No response (errors: {stats['errors']})")

            if stats["sent"] % 12 == 0:
                print(f"\n  -- 1 min summary: {stats['sent']} sent | "
                      f"{stats['attacks']} attacks | "
                      f"{stats['errors']} errors --\n")

            time.sleep(INTERVAL_SEC)

        except KeyboardInterrupt:
            print(f"\n\nStopped. {stats['sent']} sent, "
                  f"{stats['attacks']} attacks detected.")
            sys.exit(0)
        except Exception as e:
            print(f"[ERROR] {e}")
            time.sleep(INTERVAL_SEC)


if __name__ == "__main__":
    main()
