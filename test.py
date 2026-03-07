"""
LogSentinel Windows Agent
--------------------------
Connects to Railway using a raw SSL socket (IP direct),
bypassing all DNS resolution entirely.

HOW TO RUN:
    pip install psutil requests
    python logsentinel_agent.py
"""

import time
import socket
import ssl
import json
import http.client
import psutil
import statistics
import sys
from datetime import datetime

# ─────────────────────────────────────────────
#  CONFIG
# ─────────────────────────────────────────────
RAILWAY_IP   = "66.33.22.4"
HOSTNAME     = "logsentineldeploy-production.up.railway.app"
PORT         = 443
PATH         = "/predict"

SOURCE_IP    = None   # None = auto-detect
INTERVAL_SEC = 5
VERBOSE      = True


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
#  HTTP SENDER — raw ssl socket, no DNS needed
#  Connects to IP directly, sends correct Host
#  and SNI headers so Railway routes it right.
# ─────────────────────────────────────────────
def send_to_cloud(features: list, source_ip: str):
    payload = json.dumps({"log": features, "source": source_ip})
    headers = (
        f"POST {PATH} HTTP/1.1\r\n"
        f"Host: {HOSTNAME}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(payload.encode())}\r\n"
        f"Connection: close\r\n"
        f"\r\n"
        f"{payload}"
    )

    try:
        # 1. Open raw TCP socket to the known IP
        raw = socket.create_connection((RAILWAY_IP, PORT), timeout=10)

        # 2. Wrap with SSL — set server_hostname so SNI + cert verification
        #    use the real hostname, not the IP
        ctx = ssl.create_default_context()
        sock = ctx.wrap_socket(raw, server_hostname=HOSTNAME)

        # 3. Send HTTP request
        sock.sendall(headers.encode())

        # 4. Read response
        response = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
        sock.close()

        # 5. Parse HTTP response — split headers from body
        response_str = response.decode("utf-8", errors="replace")
        if "\r\n\r\n" in response_str:
            _, body = response_str.split("\r\n\r\n", 1)
        else:
            body = response_str

        # Handle chunked transfer encoding (strip chunk size lines)
        lines = body.strip().splitlines()
        clean_lines = []
        skip_next = False
        for line in lines:
            if skip_next:
                skip_next = False
                continue
            # chunk size lines are hex numbers
            try:
                int(line.strip(), 16)
                skip_next = False
                continue
            except ValueError:
                clean_lines.append(line)
        body = "\n".join(clean_lines).strip()

        print(f"[DEBUG] body: {repr(body[:400])}")

        return json.loads(body)

    except json.JSONDecodeError:
        print(f"[SEND ERROR] Bad JSON: {repr(body[:400])}")
        return None
    except Exception as e:
        print(f"[SEND ERROR] {e}")
        return None


# ─────────────────────────────────────────────
#  NETWORK SAMPLER
# ─────────────────────────────────────────────
class NetworkSampler:
    def __init__(self):
        self._prev      = psutil.net_io_counters()
        self._prev_time = time.time()
        self._pps_hist  = []

    def sample(self) -> dict:
        now   = time.time()
        curr  = psutil.net_io_counters()
        delta = max(now - self._prev_time, 0.001)

        bps = (curr.bytes_sent + curr.bytes_recv -
               self._prev.bytes_sent - self._prev.bytes_recv) / delta
        pps = (curr.packets_sent + curr.packets_recv -
               self._prev.packets_sent - self._prev.packets_recv) / delta

        try:
            conns  = psutil.net_connections(kind="inet")
            n_conn = len(conns)
            dst_p  = {c.raddr.port for c in conns
                      if c.raddr and c.status == "ESTABLISHED"}
            udp    = len(dst_p)
            rst    = len([c for c in conns
                          if c.status in ("TIME_WAIT", "CLOSE_WAIT")])
            rst_r  = rst / max(n_conn, 1)
        except Exception:
            n_conn, udp, rst_r = 0, 0, 0.0

        mean_iat = 1.0 / max(pps, 1.0)
        self._pps_hist.append(pps)
        if len(self._pps_hist) > 10:
            self._pps_hist.pop(0)
        std_iat = statistics.stdev(self._pps_hist) if len(self._pps_hist) > 1 else 0.0

        silent        = bps < 200 and pps < 1.0
        silence_ratio = 1.0 if silent else 0.0
        tcp_flags     = min(udp / max(pps, 1), 10.0)

        self._prev      = curr
        self._prev_time = now

        return {
            "features": [
                float(n_conn), float(udp), float(bps), float(pps),
                float(mean_iat), float(std_iat), float(tcp_flags),
                float(rst_r), float(delta), float(silence_ratio),
            ],
            "meta": {
                "bps": round(bps, 1), "pps": round(pps, 2),
                "dst_ports": udp, "conns": n_conn,
                "silent": silent,
            }
        }


# ─────────────────────────────────────────────
#  DISPLAY
# ─────────────────────────────────────────────
RED = "\033[91m"; YELLOW = "\033[93m"; GREEN = "\033[92m"; RESET = "\033[0m"

def print_result(r: dict, m: dict):
    label = r.get("label", "?")
    ts    = datetime.now().strftime("%H:%M:%S")
    color = RED if label == "ATTACK" else (YELLOW if label == "SILENCE" else GREEN)

    print(f"\n[{ts}] {color}► {label}{RESET}", end="")
    if r.get("attack_type"):   print(f"  |  {r['attack_type']}", end="")
    if r.get("kill_chain_stage"): print(f"  |  {r['kill_chain_stage']}", end="")
    print(f"  |  Conf:{r.get('confidence',0):.0f}%"
          f"  Risk:{r.get('session_risk_score',0):.1f}"
          f"  Anomaly:{r.get('anomaly_score',0):.4f}")
    print(f"         {m['bps']:.0f} B/s  {m['pps']:.1f} pps"
          f"  {m['dst_ports']} dst_ports"
          f"{'  [SILENT]' if m['silent'] else ''}")

    if VERBOSE and label == "ATTACK":
        for mt in r.get("mitre_attack", []):
            print(f"         MITRE: {mt.get('tactic')} / "
                  f"{mt.get('technique')} — {mt.get('name')}")
        llm = r.get("llm_explanation", "")
        if llm:
            print(f"         AI: {str(llm)[:120]}")


# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────
def main():
    src     = SOURCE_IP or get_local_ip()
    sampler = NetworkSampler()

    print("=" * 60)
    print("  LogSentinel Windows Agent")
    print("=" * 60)
    print(f"  Endpoint   : {HOSTNAME}{PATH}")
    print(f"  Direct IP  : {RAILWAY_IP}:{PORT}  (no DNS needed)")
    print(f"  Source IP  : {src}")
    print(f"  Interval   : {INTERVAL_SEC}s")
    print("=" * 60)
    print("  Sampling and shipping to cloud... Ctrl+C to stop\n")

    sampler.sample()          # warm-up
    time.sleep(INTERVAL_SEC)

    stats = {"sent": 0, "attacks": 0, "errors": 0}

    while True:
        try:
            data   = sampler.sample()
            result = send_to_cloud(data["features"], src)
            stats["sent"] += 1

            if result:
                if result.get("label") == "ATTACK":
                    stats["attacks"] += 1
                print_result(result, data["meta"])
            else:
                stats["errors"] += 1
                print(f"[{datetime.now().strftime('%H:%M:%S')}]"
                      f" X No response  (errors: {stats['errors']})")

            if stats["sent"] % 12 == 0:
                print(f"\n  -- 1 min: {stats['sent']} sent | "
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
