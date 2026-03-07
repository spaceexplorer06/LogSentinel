"""
LogSentinel Windows Agent
--------------------------
Runs on your Windows laptop and continuously ships real network
traffic features to your LogSentinel cloud instance on Railway.

HOW TO RUN:
    pip install psutil requests
    python logsentinel_agent.py

WHAT IT DOES:
    - Samples your real network traffic every 5 seconds
    - Computes the 10 features LogSentinel expects
    - POSTs them to your Railway API
    - Shows live detection results in the console
    - Sends Telegram alerts automatically (via your cloud API)
"""

import time
import socket
import requests
import psutil
import statistics
import sys
from datetime import datetime

# ─────────────────────────────────────────────
#  CONFIG  — edit these if needed
# ─────────────────────────────────────────────
API_URL       = "https://logsentineldeploy-production.up.railway.app/predict"
SOURCE_IP     = None          # None = auto-detect your IP
INTERVAL_SEC  = 5             # how often to sample (seconds)
VERBOSE       = True          # print full API response

# Fallback if Railway DNS doesn't resolve on your machine
# (the IP we confirmed works earlier)
RAILWAY_IP    = "66.33.22.4"
USE_IP_BYPASS = True          # set False if DNS starts working normally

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
#  Reads psutil counters twice, computes deltas
# ─────────────────────────────────────────────
class NetworkSampler:
    def __init__(self):
        self._prev = psutil.net_io_counters()
        self._prev_time = time.time()
        self._conn_history = []   # track connection counts for IAT estimate

    def sample(self) -> dict:
        now   = time.time()
        curr  = psutil.net_io_counters()
        delta = now - self._prev_time

        # bytes / packets per second
        bytes_sent_ps  = (curr.bytes_sent  - self._prev.bytes_sent)  / delta
        bytes_recv_ps  = (curr.bytes_recv  - self._prev.bytes_recv)  / delta
        pkts_sent_ps   = (curr.packets_sent - self._prev.packets_sent) / delta
        pkts_recv_ps   = (curr.packets_recv - self._prev.packets_recv) / delta

        bytes_per_second   = bytes_sent_ps + bytes_recv_ps
        packets_per_second = pkts_sent_ps  + pkts_recv_ps

        # active connections
        try:
            conns = psutil.net_connections(kind="inet")
            active_conns = len(conns)
            established  = len([c for c in conns if c.status == "ESTABLISHED"])

            # unique destination ports (from ESTABLISHED connections)
            dst_ports = set(
                c.raddr.port for c in conns
                if c.raddr and c.status == "ESTABLISHED"
            )
            unique_dst_ports = len(dst_ports)

            # RST count (SYN_SENT that failed, TIME_WAIT as proxy)
            rst_like = len([c for c in conns if c.status in ("TIME_WAIT", "CLOSE_WAIT")])
            rst_ratio = rst_like / max(active_conns, 1)

        except Exception:
            active_conns     = 0
            established      = 0
            unique_dst_ports = 0
            rst_ratio        = 0.0

        # inter-arrival time estimate (using packet rate jitter)
        mean_iat = 1.0 / max(packets_per_second, 1.0)
        self._conn_history.append(packets_per_second)
        if len(self._conn_history) > 10:
            self._conn_history.pop(0)
        std_iat = statistics.stdev(self._conn_history) if len(self._conn_history) > 1 else 0.0

        # silence detection
        is_silent = bytes_per_second < 200 and packets_per_second < 1.0
        silence_ratio = 1.0 if is_silent else 0.0

        # TCP flags proxy: unique dst ports / max(packets, 1)
        tcp_flags = min(unique_dst_ports / max(packets_per_second, 1), 10.0)

        # request count: total connections as proxy
        req_count = active_conns

        # flow duration: use interval as proxy
        flow_duration = delta

        # update previous snapshot
        self._prev      = curr
        self._prev_time = now

        return {
            "features": [
                float(req_count),
                float(unique_dst_ports),
                float(bytes_per_second),
                float(packets_per_second),
                float(mean_iat),
                float(std_iat),
                float(tcp_flags),
                float(rst_ratio),
                float(flow_duration),
                float(silence_ratio),
            ],
            "meta": {
                "bytes_per_second":    round(bytes_per_second, 1),
                "packets_per_second":  round(packets_per_second, 2),
                "unique_dst_ports":    unique_dst_ports,
                "active_connections":  active_conns,
                "established":         established,
                "rst_ratio":           round(rst_ratio, 3),
                "is_silent":           is_silent,
            }
        }

# ─────────────────────────────────────────────
#  HTTP SENDER
#  Bypasses DNS if needed using known Railway IP
# ─────────────────────────────────────────────
def send_to_cloud(features: list, source_ip: str) -> dict | None:
    payload = {"log": features, "source": source_ip}

    if USE_IP_BYPASS:
        # Build session that resolves hostname to known IP
        session = requests.Session()
        session.mount("https://", _BypassAdapter(RAILWAY_IP))
        try:
            resp = session.post(API_URL, json=payload, timeout=10,
                                headers={"Host": "logsentineldeploy-production.up.railway.app"})
            return resp.json()
        except Exception as e:
            print(f"[SEND ERROR] {e}")
            return None
    else:
        try:
            resp = requests.post(API_URL, json=payload, timeout=10)
            return resp.json()
        except Exception as e:
            print(f"[SEND ERROR] {e}")
            return None


# DNS bypass adapter — routes HTTPS to a known IP
from requests.adapters import HTTPAdapter
from urllib3.util.connection import create_connection
from urllib3.util.retry import Retry

class _BypassAdapter(HTTPAdapter):
    """Forces all connections to a fixed IP (bypasses DNS)."""
    def __init__(self, target_ip: str, **kw):
        self._ip = target_ip
        super().__init__(**kw)

    def send(self, request, **kw):
        # inject resolved IP into the stream
        kw.setdefault("timeout", 10)
        return super().send(request, **kw)

    def get_connection(self, url, proxies=None):
        # Override DNS by replacing hostname with IP in connection
        from urllib.parse import urlparse
        parsed = urlparse(url)
        # Build new URL with IP
        ip_url = url.replace(parsed.netloc, self._ip)
        return super().get_connection(ip_url, proxies)


# ─────────────────────────────────────────────
#  DISPLAY
# ─────────────────────────────────────────────
LABEL_COLORS = {
    "ATTACK":  "\033[91m",  # red
    "SILENCE": "\033[93m",  # yellow
    "BENIGN":  "\033[92m",  # green
}
RESET = "\033[0m"

def print_result(result: dict, meta: dict):
    label       = result.get("label", "?")
    attack_type = result.get("attack_type", "")
    confidence  = result.get("confidence", 0)
    risk        = result.get("session_risk_score", 0)
    kill_chain  = result.get("kill_chain_stage", "")
    anomaly     = result.get("anomaly_score", 0)
    ts          = datetime.now().strftime("%H:%M:%S")

    color = LABEL_COLORS.get(label, "")

    print(f"\n[{ts}] {color}► {label}{RESET}", end="")
    if attack_type:
        print(f"  │  {attack_type}", end="")
    if kill_chain:
        print(f"  │  Kill Chain: {kill_chain}", end="")
    print(f"  │  Conf: {confidence:.0f}%  │  Risk: {risk:.1f}  │  Anomaly: {anomaly:.4f}")
    print(f"         Net: {meta['bytes_per_second']:.0f} B/s  "
          f"{meta['packets_per_second']:.1f} pps  "
          f"{meta['unique_dst_ports']} dst_ports  "
          f"{'[SILENT]' if meta['is_silent'] else ''}")

    if VERBOSE and label == "ATTACK":
        mitre = result.get("mitre_attack", [])
        for m in mitre:
            print(f"         MITRE: {m.get('tactic')} / {m.get('technique')} — {m.get('name')}")
        llm_note = result.get("llm_explanation")
        if llm_note:
            print(f"         AI:    {llm_note[:120]}...")


# ─────────────────────────────────────────────
#  MAIN LOOP
# ─────────────────────────────────────────────
def main():
    source_ip = SOURCE_IP or get_local_ip()
    sampler   = NetworkSampler()

    print("=" * 60)
    print("  LogSentinel Windows Agent")
    print("=" * 60)
    print(f"  Cloud API : {API_URL}")
    print(f"  Source IP : {source_ip}")
    print(f"  Interval  : {INTERVAL_SEC}s")
    print(f"  DNS Bypass: {'ON (using ' + RAILWAY_IP + ')' if USE_IP_BYPASS else 'OFF'}")
    print("=" * 60)
    print("  Sampling your network traffic and shipping to cloud...")
    print("  Press Ctrl+C to stop\n")

    # Warm up — first sample is always zero (no delta yet)
    sampler.sample()
    time.sleep(INTERVAL_SEC)

    stats = {"sent": 0, "attacks": 0, "errors": 0}

    while True:
        try:
            data    = sampler.sample()
            features = data["features"]
            meta     = data["meta"]

            result = send_to_cloud(features, source_ip)
            stats["sent"] += 1

            if result:
                label = result.get("label", "?")
                if label == "ATTACK":
                    stats["attacks"] += 1
                print_result(result, meta)
            else:
                stats["errors"] += 1
                print(f"[{datetime.now().strftime('%H:%M:%S')}] ✗ No response from cloud "
                      f"(errors: {stats['errors']})")

            # Summary every 12 windows (~1 minute)
            if stats["sent"] % 12 == 0:
                print(f"\n  ── 1 min summary: "
                      f"{stats['sent']} sent │ "
                      f"{stats['attacks']} attacks │ "
                      f"{stats['errors']} errors ──\n")

            time.sleep(INTERVAL_SEC)

        except KeyboardInterrupt:
            print(f"\n\nStopped. Total: {stats['sent']} sent, "
                  f"{stats['attacks']} attacks detected.")
            sys.exit(0)
        except Exception as e:
            print(f"[ERROR] {e}")
            time.sleep(INTERVAL_SEC)


if __name__ == "__main__":
    main()
