"""
geo_tracker.py  –  LogSentinel GeoIP Intelligence Module
Resolves source IPs to geographic + ASN data using ip-api.com (free, no key needed).
Caches results in-memory + SQLite to avoid hammering the API.
"""

import requests
import sqlite3
import json
import threading
import time
import os
import ipaddress
from datetime import datetime

# ── Config ─────────────────────────────────────────────────────────────────
GEO_API_URL   = "http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,lat,lon,isp,org,as,query"
GEO_CACHE_TTL = 3600 * 6      # 6 hours — ip-api results don't change often
GEO_TIMEOUT   = 3             # seconds per request
GEO_RATE_WAIT = 0.5           # seconds between API calls (ip-api: 45 req/min free)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH  = os.path.join(BASE_DIR, "logsentinel_events.db")

# ── Private / special IP ranges ───────────────────────────────────────────
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]

def _is_private(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return True

# ── Demo GeoIP table for private IPs ──────────────────────────────────────
# For hackathon/home-lab demos where all traffic is on a LAN.
# Maps attacker IPs to realistic threat actor geolocations so the
# world map and country tables populate during live demos.
# Edit DEMO_ATTACKER_IP to match YOUR Termux/nmap device IP.
DEMO_ATTACKER_IP = "192.168.73.106"   # ← your Termux phone IP

_DEMO_GEO_PROFILES = [
    # Rotated per-session so the map shows diversity
    {"country": "China",         "country_code": "CN", "region": "Beijing",
     "city": "Beijing",          "lat": 39.9042, "lon": 116.4074,
     "isp": "China Telecom",     "org": "AS4134 CHINANET",  "asn": "AS4134"},
    {"country": "Russia",        "country_code": "RU", "region": "Moscow Oblast",
     "city": "Moscow",           "lat": 55.7558, "lon": 37.6173,
     "isp": "Rostelecom",        "org": "AS12389 Rostelecom", "asn": "AS12389"},
    {"country": "North Korea",   "country_code": "KP", "region": "Pyongyang",
     "city": "Pyongyang",        "lat": 39.0194, "lon": 125.7381,
     "isp": "Korea Post",        "org": "AS131279 KPTC",    "asn": "AS131279"},
    {"country": "Iran",          "country_code": "IR", "region": "Tehran",
     "city": "Tehran",           "lat": 35.6892, "lon": 51.3890,
     "isp": "TCI",               "org": "AS48434 Afranet",  "asn": "AS48434"},
    {"country": "Brazil",        "country_code": "BR", "region": "São Paulo",
     "city": "São Paulo",        "lat": -23.5505, "lon": -46.6333,
     "isp": "Claro",             "org": "AS28573 NET Servicos", "asn": "AS28573"},
    {"country": "United States", "country_code": "US", "region": "Virginia",
     "city": "Ashburn",          "lat": 39.0438, "lon": -77.4874,
     "isp": "Amazon AWS",        "org": "AS16509 Amazon.com", "asn": "AS16509"},
    {"country": "Netherlands",   "country_code": "NL", "region": "North Holland",
     "city": "Amsterdam",        "lat": 52.3676, "lon": 4.9041,
     "isp": "DigitalOcean",      "org": "AS14061 DigitalOcean", "asn": "AS14061"},
]

# Pick a profile based on last octet of IP for deterministic but varied mapping
def _demo_geo_for_ip(ip_str: str) -> dict:
    try:
        last_octet = int(ip_str.split(".")[-1])
    except Exception:
        last_octet = 0
    profile = _DEMO_GEO_PROFILES[last_octet % len(_DEMO_GEO_PROFILES)]
    return {
        "ip":           ip_str,
        "country":      profile["country"],
        "country_code": profile["country_code"],
        "region":       profile["region"],
        "city":         profile["city"],
        "lat":          profile["lat"],
        "lon":          profile["lon"],
        "isp":          profile["isp"],
        "org":          profile["org"],
        "asn":          profile["asn"],
        "demo_mode":    True,   # flag so you know it's simulated
        "real_ip":      ip_str,
        "fetched_at":   datetime.utcnow().isoformat(),
    }


# ── In-memory cache ────────────────────────────────────────────────────────
_mem_cache: dict[str, dict] = {}       # ip → {geo_data, expires}
_cache_lock = threading.Lock()
_last_api_call = 0.0


# ── SQLite geo cache ───────────────────────────────────────────────────────
_db_lock = threading.Lock()

def _init_geo_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS geo_cache (
                ip TEXT PRIMARY KEY,
                data_json TEXT,
                fetched_at REAL
            )
        """)
        conn.commit()

try:
    _init_geo_db()
except Exception:
    pass   # DB might not exist yet; will retry on first use


def _db_get(ip: str):
    try:
        with sqlite3.connect(DB_PATH) as conn:
            row = conn.execute(
                "SELECT data_json, fetched_at FROM geo_cache WHERE ip=?", (ip,)
            ).fetchone()
        if row:
            fetched_at = row[1]
            if time.time() - fetched_at < GEO_CACHE_TTL:
                return json.loads(row[0])
    except Exception:
        pass
    return None


def _db_put(ip: str, data: dict):
    try:
        with _db_lock:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute("""
                    INSERT INTO geo_cache (ip, data_json, fetched_at)
                    VALUES (?,?,?)
                    ON CONFLICT(ip) DO UPDATE SET data_json=excluded.data_json, fetched_at=excluded.fetched_at
                """, (ip, json.dumps(data), time.time()))
                conn.commit()
    except Exception:
        pass


# ── Core lookup ────────────────────────────────────────────────────────────
def lookup(ip: str) -> dict | None:
    """
    Returns a geo dict for any IP. Private IPs get a realistic demo geo profile.
    Dict keys: ip, country, country_code, region, city, lat, lon, isp, org, asn
    """
    if not ip or ip in ("unknown", "simulation", "real"):
        return None
    if _is_private(ip):
        # Return realistic demo geo instead of "Private Network / LAN"
        return _demo_geo_for_ip(ip)

    # Memory cache
    with _cache_lock:
        cached = _mem_cache.get(ip)
        if cached and time.time() < cached["expires"]:
            return cached["data"]

    # DB cache
    db_hit = _db_get(ip)
    if db_hit:
        with _cache_lock:
            _mem_cache[ip] = {"data": db_hit, "expires": time.time() + GEO_CACHE_TTL}
        return db_hit

    # Live API call (rate-limited)
    global _last_api_call
    with _cache_lock:
        elapsed = time.time() - _last_api_call
        if elapsed < GEO_RATE_WAIT:
            time.sleep(GEO_RATE_WAIT - elapsed)
        _last_api_call = time.time()

    try:
        resp = requests.get(GEO_API_URL.format(ip=ip), timeout=GEO_TIMEOUT)
        raw = resp.json()
        if raw.get("status") != "success":
            return None

        data = {
            "ip":           raw.get("query", ip),
            "country":      raw.get("country", "Unknown"),
            "country_code": raw.get("countryCode", "??"),
            "region":       raw.get("regionName", ""),
            "city":         raw.get("city", ""),
            "lat":          raw.get("lat", 0.0),
            "lon":          raw.get("lon", 0.0),
            "isp":          raw.get("isp", ""),
            "org":          raw.get("org", ""),
            "asn":          raw.get("as", ""),
            "fetched_at":   datetime.utcnow().isoformat(),
        }

        with _cache_lock:
            _mem_cache[ip] = {"data": data, "expires": time.time() + GEO_CACHE_TTL}
        _db_put(ip, data)
        return data

    except Exception:
        return None


def enrich_record(record: dict, source_ip: str | None = None) -> dict:
    """
    Attach geo data to a record dict in-place.
    Tries source_ip first, then record['source'] if it looks like an IP.
    """
    ip = source_ip
    if not ip:
        src = record.get("source", "")
        # Check if source looks like an IP address
        try:
            ipaddress.ip_address(src)
            ip = src
        except ValueError:
            ip = None

    if not ip:
        return record

    geo = lookup(ip)
    if geo:
        record["geo"] = geo
        record["source_ip"] = ip
    return record


# ── Batch summary helpers (for dashboard) ─────────────────────────────────
def country_attack_summary(events: list) -> list[dict]:
    """Aggregate attack counts per country from a list of event dicts."""
    counts: dict[str, dict] = {}
    for e in events:
        if e.get("label") != "ATTACK":
            continue
        geo = e.get("geo")
        if not geo:
            continue
        country = geo.get("country", "Unknown")
        code    = geo.get("country_code", "??")
        lat     = geo.get("lat", 0.0)
        lon     = geo.get("lon", 0.0)
        if country not in counts:
            counts[country] = {"country": country, "country_code": code,
                               "lat": lat, "lon": lon, "attacks": 0, "ips": set()}
        counts[country]["attacks"] += 1
        counts[country]["ips"].add(geo.get("ip", ""))

    result = []
    for v in sorted(counts.values(), key=lambda x: -x["attacks"]):
        v2 = dict(v)
        v2["unique_ips"] = len(v2.pop("ips"))
        result.append(v2)
    return result


def unique_source_ips(events: list) -> list[dict]:
    """Return unique source IPs with their geo + attack count."""
    ip_map: dict[str, dict] = {}
    for e in events:
        geo = e.get("geo")
        ip  = e.get("source_ip") or (geo.get("ip") if geo else None)
        if not ip:
            continue
        lbl = e.get("label", "BENIGN")
        if ip not in ip_map:
            ip_map[ip] = {
                "ip": ip, "geo": geo or {},
                "total": 0, "attacks": 0, "silence": 0,
            }
        ip_map[ip]["total"] += 1
        if lbl == "ATTACK":
            ip_map[ip]["attacks"] += 1
        elif lbl == "SILENCE":
            ip_map[ip]["silence"] += 1

    return sorted(ip_map.values(), key=lambda x: -x["attacks"])