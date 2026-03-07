# dashboard.py  –  LogSentinel SOC Dashboard  (v2 — with PDF Reports + GeoIP)
import streamlit as st
import pandas as pd
import requests as req
from streamlit_autorefresh import st_autorefresh
import altair as alt
import json
import math

# ─────────────────────────────────────────────
# PAGE CONFIG
# ─────────────────────────────────────────────
st.set_page_config(
    page_title="LogSentinel SOC",
    layout="wide",
    page_icon="🛰️",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────
# DARK THEME OVERRIDE
# ─────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap');

html, body, [class*="css"] {
    font-family: 'Rajdhani', sans-serif;
    background-color: #0a0e17;
    color: #c9d1d9;
}
h1,h2,h3,h4 { font-family: 'Share Tech Mono', monospace; }

[data-testid="metric-container"] {
    background: #0d1117;
    border: 1px solid #1f2a3a;
    border-radius: 8px;
    padding: 12px 16px;
}
.risk-low    { color: #39d353; }
.risk-medium { color: #f5a623; }
.risk-high   { color: #f97316; }
.risk-critical{ color: #ef4444; animation: pulse 1s infinite; }

@keyframes pulse {
  0%,100% { opacity:1; }
  50%      { opacity:.4; }
}

.kc-badge {
    display:inline-block;
    padding: 4px 12px;
    border-radius: 20px;
    font-size: 0.78rem;
    font-family: 'Share Tech Mono', monospace;
    margin: 2px 4px;
    border: 1px solid;
}
.kc-recon   { background:#0d1f3c; border-color:#3b82f6; color:#93c5fd; }
.kc-persist { background:#1a1205; border-color:#f59e0b; color:#fcd34d; }
.kc-c2      { background:#120d1f; border-color:#a855f7; color:#d8b4fe; }
.kc-exfil   { background:#1f0d12; border-color:#ec4899; color:#f9a8d4; }
.kc-impact  { background:#1f0d0d; border-color:#ef4444; color:#fca5a5; }
.kc-evasion { background:#0d1f12; border-color:#10b981; color:#6ee7b7; }
.kc-unknown { background:#1a1a1a; border-color:#6b7280; color:#9ca3af; }

.cf-row { margin: 6px 0; }
.cf-label { font-size:0.82rem; color:#8b949e; margin-bottom:2px; }
.cf-bar-bg { background:#1f2937; border-radius:4px; height:10px; }
.cf-bar-fill { height:10px; border-radius:4px; }

.incident-card {
    background: #0d1117;
    border: 1px solid #1f2a3a;
    border-left: 4px solid #ef4444;
    border-radius: 8px;
    padding: 14px 18px;
    margin-bottom: 10px;
}
.incident-card.closed { border-left-color: #374151; }

.silence-episode-card {
    background: #0d1117; border: 1px solid #1f2a3a;
    border-left: 4px solid #f97316; border-radius: 6px;
    padding: 10px 14px; margin-bottom: 8px;
    font-family: 'Share Tech Mono', monospace; font-size: 0.76rem;
}
.correlation-card {
    background: #0d1117; border: 1px solid #1f2a3a;
    border-left: 4px solid #a855f7; border-radius: 6px;
    padding: 10px 14px; margin-bottom: 8px;
    font-family: 'Share Tech Mono', monospace; font-size: 0.76rem;
}

/* PDF export button */
.stDownloadButton > button {
    background: linear-gradient(135deg, #ef4444, #b91c1c) !important;
    color: white !important;
    border: none !important;
    font-family: 'Share Tech Mono', monospace !important;
    font-size: 0.95rem !important;
    padding: 0.5rem 1.2rem !important;
    border-radius: 6px !important;
    width: 100%;
}
.stDownloadButton > button:hover {
    background: linear-gradient(135deg, #f97316, #ef4444) !important;
    transform: scale(1.02);
}

/* Geo map container */
.geo-map-card {
    background: #0d1117;
    border: 1px solid #1f2a3a;
    border-radius: 8px;
    padding: 16px;
    margin-bottom: 12px;
}
.geo-ip-row {
    display:flex; align-items:center; gap:10px;
    padding: 6px 0; border-bottom: 1px solid #1f2a3a;
    font-family: 'Share Tech Mono', monospace; font-size: 0.78rem;
}
.flag { font-size: 1.2rem; }
.threat-pill {
    display:inline-block; padding:2px 8px; border-radius:10px;
    font-size:0.7rem; font-weight:700;
}
.threat-high   { background:#3b0000; color:#fca5a5; border:1px solid #ef4444; }
.threat-medium { background:#2d2200; color:#fde68a; border:1px solid #f59e0b; }
.threat-low    { background:#0a1a0a; color:#6ee7b7; border:1px solid #39d353; }
</style>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────
# AUTO REFRESH
# ─────────────────────────────────────────────
st_autorefresh(interval=2000, key="ls_refresh")

API_BASE = "http://127.0.0.1:8000"

# ─────────────────────────────────────────────
# PDF REPORT GENERATOR  (runs locally in dashboard process)
# ─────────────────────────────────────────────
def generate_pdf_report(events, stats, incidents, baseline):
    """Call the report generator and return PDF bytes."""
    try:
        from report_generator import generate_incident_report
        pdf_bytes = generate_incident_report(
            events=events,
            stats=stats,
            incidents=incidents,
            baseline=baseline,
        )
        return pdf_bytes
    except Exception as e:
        st.error(f"PDF generation failed: {e}")
        return None

# ─────────────────────────────────────────────
# SIDEBAR  –  Attack Simulation + Controls
# ─────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🛰️ LogSentinel SOC")
    st.markdown("---")

    # ── PDF EXPORT (top of sidebar, prominent) ──
    st.markdown("### 📄 Incident Report")
    st.caption("Export full forensic PDF: timeline, MITRE, features, risk trajectory.")
    if st.button("⬇️ Generate & Download PDF", use_container_width=True, type="primary"):
        with st.spinner("Generating forensic report..."):
            # Fetch fresh data for report
            def safe_get_r(url):
                try:
                    return req.get(url, timeout=5).json()
                except Exception:
                    return None

            r_events    = safe_get_r(f"{API_BASE}/results") or []
            r_stats     = safe_get_r(f"{API_BASE}/stats")
            r_incidents = safe_get_r(f"{API_BASE}/incidents")
            r_baseline  = safe_get_r(f"{API_BASE}/baseline")

            pdf_bytes = generate_pdf_report(r_events, r_stats, r_incidents, r_baseline)
            if pdf_bytes:
                ts = __import__("datetime").datetime.utcnow().strftime("%Y%m%d_%H%M%S")
                st.download_button(
                    label="📥 Click to Save PDF",
                    data=pdf_bytes,
                    file_name=f"LogSentinel_Incident_Report_{ts}.pdf",
                    mime="application/pdf",
                    use_container_width=True,
                )
                st.success("✅ Report ready!")

    st.markdown("---")
    st.markdown("### 🧪 Attack Simulator")
    st.caption("Inject synthetic feature vectors to demo detection without a real scan.")

    SIMULATIONS = {
        "🔍 Port Scan":       [150, 85, 12000,   55,  0.003, 0.001, 2,  0.45, 5.0, 0.0],
        "💥 DoS Attack":      [800,  3, 900000, 350, 0.0008,0.0003,18,  0.02, 5.0, 0.0],
        "📤 Data Exfil":      [200,  8,2500000,  40,  0.012, 0.008, 4,  0.05, 5.0, 0.0],
        "👻 Network Silence": [0,    0,      0,   0,  0.0,   0.0,   0,  0.00, 5.0, 1.0],
        "🐢 Low-and-Slow":    [5,    2,    800, 0.8,  1.2,   0.5,   2,  0.05, 5.0, 0.1],
        "✅ Benign Traffic":  [40,   4,  45000,  12,  0.08,  0.04,  6,  0.02, 5.0, 0.0],
    }

    for label, vec in SIMULATIONS.items():
        if st.button(label, key=f"sim_{label}", use_container_width=True):
            try:
                r = req.post(f"{API_BASE}/predict",
                             json={"log": vec, "source": "simulation"}, timeout=3)
                result = r.json()
                detected = result.get("label", "?")
                attack   = result.get("attack_type") or "–"
                risk     = result.get("session_risk_score", 0)
                color    = "🔴" if detected == "ATTACK" else ("🟡" if detected == "SILENCE" else "🟢")
                st.success(f"{color} {detected} · {attack} · risk={risk:.0f}")
            except Exception as e:
                st.error(f"API error: {e}")

    st.markdown("---")
    st.markdown("### 🤖 AI Configuration")
    groq_key_input = st.text_input(
        "Groq API Key",
        type="password",
        placeholder="gsk_...",
        help="Get a free key at console.groq.com — enables AI narratives, predictions & playbooks"
    )
    if groq_key_input:
        import os
        os.environ["GROQ_API_KEY"] = groq_key_input
        st.success("✅ Groq key set — AI features active")
    try:
        health_data = req.get(f"{API_BASE}/health", timeout=3).json()
    except Exception:
        health_data = None
    if health_data:
        llm_info = health_data.get("llm", {})
        if llm_info.get("enabled"):
            st.markdown(
                '<span style="color:#a855f7;font-size:0.8rem">🤖 AI: ' +
                f'{llm_info.get("model","?")} via {llm_info.get("provider","?")}</span>',
                unsafe_allow_html=True
            )
        else:
            st.markdown(
                '<span style="color:#6b7280;font-size:0.78rem">⚪ AI: fallback mode (set GROQ_API_KEY)</span>',
                unsafe_allow_html=True
            )
    st.markdown("---")
    st.markdown("### ⚙️ Settings")
    show_counterfactuals = st.checkbox("Show Counterfactuals Panel", value=True)
    show_raw_json        = st.checkbox("Show Raw JSON (latest event)", value=False)
    show_silence         = st.checkbox("Show Silence Intelligence", value=True)
    show_geo             = st.checkbox("Show GeoIP Intelligence", value=True)
    st.markdown("---")
    st.caption("Copyright © Reserved by Rheonix")

# ─────────────────────────────────────────────
# FETCH DATA
# ─────────────────────────────────────────────
def safe_get(url, timeout=3):
    try:
        r = req.get(url, timeout=timeout)
        return r.json()
    except Exception:
        return None

events         = safe_get(f"{API_BASE}/results") or []
baseline_info  = safe_get(f"{API_BASE}/baseline")
stats_info     = safe_get(f"{API_BASE}/stats")
incidents_info = safe_get(f"{API_BASE}/incidents")
silence_map_data = safe_get(f"{API_BASE}/silence/map")
silence_eps_data = safe_get(f"{API_BASE}/silence/episodes")

if not events:
    st.title("🛰️ LogSentinel – Live SOC Dashboard")
    st.warning("No events yet. Start the traffic listener or use the Attack Simulator in the sidebar.")
    st.stop()

if isinstance(events, dict):
    events = [events]

df = pd.DataFrame(events)

for col in ["anomaly_score", "confidence", "mahal_distance", "session_risk_score"]:
    if col not in df.columns:
        df[col] = 0.0
    df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)

for col in ["label", "attack_type", "timestamp", "incident_id", "risk_level"]:
    if col not in df.columns:
        df[col] = "N/A"

last = df.iloc[-1]

# ─────────────────────────────────────────────
# HEADER + STATUS BANNER
# ─────────────────────────────────────────────
st.title("🛰️ LogSentinel – Live SOC Dashboard")

label_now = str(last.get("label", "BENIGN"))
if label_now == "ATTACK":
    st.error(f"🚨 ACTIVE THREAT DETECTED — {last.get('attack_type','Unknown')}  |  Incident: {last.get('incident_id','–')}")
elif label_now == "SILENCE":
    st.warning("🔇 NETWORK SILENCE DETECTED — Possible Defense Evasion")
else:
    st.success("🟢 Network Behavior Normal")

# ─────────────────────────────────────────────
# ROW 1: KEY METRICS
# ─────────────────────────────────────────────
c1, c2, c3, c4, c5, c6, c7 = st.columns(7)
c1.metric("Total Events",    len(df))
c2.metric("Attacks",         int((df["label"] == "ATTACK").sum()))
c3.metric("Silence Events",  int((df["label"] == "SILENCE").sum()))
c4.metric("Last Label",      label_now)
c5.metric("Confidence",      f"{int(float(last.get('confidence', 0)))}%")
c6.metric("Mahal Distance",  round(float(last.get("mahal_distance", 0.0)), 3))
if stats_info:
    c7.metric("Attack Rate /min", stats_info.get("attack_rate_per_minute", 0))
else:
    c7.metric("Anomaly Score", round(float(last.get("anomaly_score", 0.0)), 4))

st.markdown("---")

# ─────────────────────────────────────────────
# ROW 2: SESSION RISK GAUGE  +  KILL CHAIN VISUAL
# ─────────────────────────────────────────────
col_gauge, col_kc = st.columns([1, 2])

with col_gauge:
    st.subheader("🌡️ Session Risk Score")
    risk_score = float(last.get("session_risk_score", 0.0))
    risk_lv    = str(last.get("risk_level", "LOW"))
    if stats_info:
        risk_score = float(stats_info.get("session_risk_score", risk_score))
        risk_lv    = str(stats_info.get("risk_level", risk_lv))

    color_map = {"LOW": "#39d353", "MEDIUM": "#f5a623", "HIGH": "#f97316", "CRITICAL": "#ef4444"}
    arc_color = color_map.get(risk_lv, "#39d353")
    r2, cx2, cy2 = 54, 70, 70
    circum   = 2 * math.pi * r2
    arc_span = 0.75 * circum
    filled   = round((risk_score / 100.0) * arc_span, 2)
    gap      = round(circum - filled, 2)
    track_gap  = round(circum - arc_span, 2)
    track_fill = round(arc_span, 2)
    rot = f"rotate(135 {cx2} {cy2})"

    gauge_svg = (
        f'<svg viewBox="0 0 140 148" xmlns="http://www.w3.org/2000/svg" '
        f'style="width:100%;max-width:220px;display:block;margin:0 auto 8px auto">'
        f'<circle cx="{cx2}" cy="{cy2}" r="{r2}" fill="none" stroke="#1f2937" stroke-width="13" '
        f'stroke-dasharray="{track_fill} {track_gap}" stroke-linecap="round" transform="{rot}"/>'
        f'<circle cx="{cx2}" cy="{cy2}" r="{r2}" fill="none" stroke="{arc_color}" stroke-width="13" '
        f'stroke-dasharray="{filled} {gap}" stroke-linecap="round" transform="{rot}"/>'
        f'<text x="{cx2}" y="{cy2 + 10}" text-anchor="middle" '
        f'font-family="monospace" font-size="30" font-weight="900" fill="{arc_color}">'
        f'{risk_score:.0f}</text>'
        f'<text x="{cx2}" y="{cy2 + 26}" text-anchor="middle" '
        f'font-family="sans-serif" font-size="10" fill="#4b5563">/100</text>'
        f'<text x="{cx2}" y="136" text-anchor="middle" '
        f'font-family="monospace" font-size="12" font-weight="700" fill="{arc_color}">'
        f'{risk_lv}</text>'
        f'</svg>'
    )
    st.markdown(gauge_svg, unsafe_allow_html=True)

    if stats_info:
        at_breakdown = stats_info.get("attack_type_breakdown", {})
        if at_breakdown:
            st.caption("Attack type breakdown")
            bdf = pd.DataFrame([{"type": k, "count": v} for k, v in at_breakdown.items()])
            st.dataframe(bdf, use_container_width=True, hide_index=True)

with col_kc:
    st.subheader("🔗 Kill Chain Progression")
    KC_CSS = {
        "Reconnaissance":      "kc-recon",
        "Persistence":         "kc-persist",
        "Command and Control": "kc-c2",
        "Exfiltration":        "kc-exfil",
        "Impact":              "kc-impact",
        "Defense Evasion":     "kc-evasion",
    }

    active_inc = None
    if incidents_info:
        active_inc = incidents_info.get("active")

    if active_inc:
        progression = active_inc.get("kill_chain_progression") or []
        inc_id    = active_inc.get("incident_id", "?")
        evt_count = active_inc.get("event_count", 0)
        peak      = active_inc.get("peak_risk", 0)
        multi     = "⚡ MULTI-STAGE" if active_inc.get("is_multi_stage") else ""

        if progression:
            badges_html = ""
            for i, stage in enumerate(progression):
                css   = KC_CSS.get(stage, "kc-unknown")
                arrow = " &nbsp;→&nbsp; " if i < len(progression) - 1 else ""
                badges_html += f'<span class="kc-badge {css}">{stage}</span>{arrow}'
        else:
            badges_html = '<span style="color:#6b7280;font-size:0.82rem;font-style:italic">Anomaly detected — stage pending SOC rule classification</span>'

        st.markdown(f"""
        <div class="incident-card">
          <div style="display:flex;justify-content:space-between;margin-bottom:8px">
            <span style="font-family:'Share Tech Mono',monospace;color:#ef4444;font-size:1rem">
              🔴 {inc_id} &nbsp; {multi}
            </span>
            <span style="font-size:0.8rem;color:#6b7280">{evt_count} events · peak risk {peak:.0f}</span>
          </div>
          {badges_html}
          <div style="margin-top:8px;font-size:0.78rem;color:#6b7280">
            First seen: {active_inc.get('first_seen','?')} &nbsp;|&nbsp;
            Last seen: {active_inc.get('last_seen','?')}
          </div>
        </div>
        """, unsafe_allow_html=True)
    else:
        st.info("No active incident. Kill chain will populate once an attack sequence is detected.")

    if incidents_info and incidents_info.get("history"):
        st.caption("Recent closed incidents")
        for inc in incidents_info["history"][-3:]:
            inc_id = inc.get("incident_id", "?")
            types  = ", ".join(inc.get("attack_types", []))
            stages = " → ".join(inc.get("kill_chain_progression", []))
            st.markdown(f"""
            <div class="incident-card closed">
              <span style="font-family:'Share Tech Mono',monospace;color:#6b7280">✅ {inc_id}</span>
              &nbsp;·&nbsp; {types} &nbsp;·&nbsp;
              <span style="color:#4b5563">{stages}</span>
              &nbsp; <span style="font-size:0.78rem;color:#374151">({inc.get('event_count',0)} events)</span>
            </div>
            """, unsafe_allow_html=True)

st.markdown("---")

# ─────────────────────────────────────────────
# ROW 2.5: GEO IP INTELLIGENCE  ★ NEW ★
# ─────────────────────────────────────────────
if show_geo:
    st.subheader("🌍 GeoIP Threat Intelligence")

    # Collect geo data from events
    geo_events = [e for e in events if isinstance(e.get("geo"), dict) and not e["geo"].get("private")]
    attack_geo = [e for e in geo_events if e.get("label") == "ATTACK"]

    if geo_events:
        # ── World scatter map ──────────────────────────────────────────────
        map_rows = []
        for e in geo_events:
            geo = e["geo"]
            lbl = e.get("label", "BENIGN")
            map_rows.append({
                "lat":     float(geo.get("lat", 0)),
                "lon":     float(geo.get("lon", 0)),
                "label":   lbl,
                "country": geo.get("country", "?"),
                "city":    geo.get("city", ""),
                "isp":     geo.get("isp", ""),
                "ip":      geo.get("ip", ""),
                "size":    40 if lbl == "ATTACK" else 15,
            })

        map_df = pd.DataFrame(map_rows)

        # Colour column for Altair
        map_df["color"] = map_df["label"].map({
            "ATTACK": "#ef4444", "SILENCE": "#f59e0b", "BENIGN": "#39d353"
        }).fillna("#6b7280")

        st.caption("🗺️ Live Threat Origin Map — red=ATTACK · amber=SILENCE · green=BENIGN")

        world_chart = (
            alt.Chart(map_df)
            .mark_circle(opacity=0.8, stroke="#ffffff", strokeWidth=0.5)
            .encode(
                longitude="lon:Q",
                latitude="lat:Q",
                size=alt.Size("size:Q", scale=alt.Scale(range=[60, 300]), legend=None),
                color=alt.Color("color:N", scale=None),
                tooltip=["ip:N", "country:N", "city:N", "isp:N", "label:N"],
            )
            .project(type="naturalEarth1")
            .properties(width=700, height=320)
            .configure_view(fill="#0a0e17", stroke="#1f2a3a")
            .configure(background="#0a0e17")
        )
        st.altair_chart(world_chart, use_container_width=True)

        # ── Country summary table + IP table ──────────────────────────────
        geo_col1, geo_col2 = st.columns(2)

        with geo_col1:
            st.caption("🏳️ Attack Events by Country")
            try:
                from geo_tracker import country_attack_summary
                country_rows = country_attack_summary(events)
            except ImportError:
                # Fallback if geo_tracker not on path yet
                country_counts = {}
                for e in attack_geo:
                    geo = e["geo"]
                    c = geo.get("country", "Unknown")
                    country_counts[c] = country_counts.get(c, 0) + 1
                country_rows = [{"country": k, "attacks": v}
                                for k, v in sorted(country_counts.items(), key=lambda x: -x[1])]

            if country_rows:
                cdf = pd.DataFrame(country_rows)
                show_cols = [c for c in ["country", "city", "attacks", "unique_ips"] if c in cdf.columns]
                st.dataframe(cdf[show_cols], use_container_width=True, hide_index=True)
            else:
                st.info("No geolocated attack events yet.")

        with geo_col2:
            st.caption("📡 Top Attacking IPs")
            try:
                from geo_tracker import unique_source_ips
                ip_rows = unique_source_ips(events)
            except ImportError:
                ip_rows = []
                seen_ips = {}
                for e in events:
                    ip = e.get("source_ip") or (e.get("geo") or {}).get("ip")
                    if not ip:
                        continue
                    if ip not in seen_ips:
                        seen_ips[ip] = {"ip": ip, "attacks": 0, "total": 0,
                                        "country": (e.get("geo") or {}).get("country", "?"),
                                        "city":    (e.get("geo") or {}).get("city", "?")}
                    seen_ips[ip]["total"] += 1
                    if e.get("label") == "ATTACK":
                        seen_ips[ip]["attacks"] += 1
                ip_rows = sorted(seen_ips.values(), key=lambda x: -x["attacks"])

            if ip_rows:
                ip_table_rows = []
                for r in ip_rows[:10]:
                    geo_info = r.get("geo", {})
                    country  = geo_info.get("country", r.get("country", "?"))
                    city     = geo_info.get("city",    r.get("city", "?"))
                    attacks  = r.get("attacks", 0)
                    total    = r.get("total", 0)
                    threat   = "HIGH" if attacks >= 3 else ("MEDIUM" if attacks >= 1 else "LOW")
                    color    = {"HIGH": "#fca5a5", "MEDIUM": "#fde68a", "LOW": "#6ee7b7"}[threat]
                    ip_table_rows.append({
                        "IP": r.get("ip", "?"),
                        "Country": country,
                        "City": city,
                        "Attacks": attacks,
                        "Total Events": total,
                        "Threat": threat,
                    })

                ip_df = pd.DataFrame(ip_table_rows)

                def color_threat(val):
                    m = {"HIGH": "color:#fca5a5;font-weight:bold",
                         "MEDIUM": "color:#fde68a;font-weight:bold",
                         "LOW": "color:#6ee7b7"}
                    return m.get(val, "")

                st.dataframe(
                    ip_df.style.applymap(color_threat, subset=["Threat"]),
                    use_container_width=True, hide_index=True
                )
            else:
                st.info("No source IP data yet. GeoIP requires real packet capture.")

    else:
        st.info(
            "🌐 No GeoIP data yet. GeoIP enrichment activates automatically when real traffic "
            "is captured with source IPs. Add `geo_tracker.enrich_record(record, source_ip)` "
            "calls in api.py's `/predict` endpoint to enable."
        )
        # Show integration hint
        with st.expander("📋 Integration guide — enable GeoIP in api.py"):
            st.code("""
# In api.py — at top:
from geo_tracker import enrich_record

# In the /predict endpoint, before appending to results:
# Get source IP from the packet (pass it in the payload or extract from scapy)
source_ip = payload.source if payload.source not in ("simulation","real") else None
record = enrich_record(record, source_ip=source_ip)

# In traffic_listener.py — send source IP in the payload:
resp = requests.post(API_URL, json={
    "log": features,
    "source": str(pkt[IP].src)   # ← send actual source IP
}, timeout=2)
""", language="python")

    st.markdown("---")

# ─────────────────────────────────────────────
# ROW 3: ANOMALY TIMELINE
# ─────────────────────────────────────────────
st.subheader("📈 Anomaly Score Timeline (Last 60 Events)")
chart_data = df.tail(60).copy()

base = alt.Chart(chart_data).encode(
    x=alt.X("timestamp:T", axis=alt.Axis(labelColor="#6b7280", gridColor="#1f2937")),
    tooltip=["timestamp", "anomaly_score", "mahal_distance", "attack_type", "label", "session_risk_score"]
)

label_color = (
    alt.when(alt.datum.label == "ATTACK").then(alt.value("#ef4444"))
       .when(alt.datum.label == "SILENCE").then(alt.value("#f59e0b"))
       .otherwise(alt.value("#39d353"))
)

line    = base.mark_line(strokeWidth=2).encode(
    y=alt.Y("anomaly_score:Q", axis=alt.Axis(labelColor="#6b7280", gridColor="#1f2937")),
    color=label_color)
points  = base.mark_point(filled=True, size=60).encode(y="anomaly_score:Q", color=label_color)
risk_ln = base.mark_line(strokeDash=[4, 4], strokeWidth=1, opacity=0.5).encode(
    y=alt.Y("session_risk_score:Q"), color=alt.value("#f97316"))

st.altair_chart(
    alt.layer(line, points, risk_ln)
      .resolve_scale(y="independent")
      .properties(height=220)
      .configure_view(strokeOpacity=0)
      .configure(background="#0a0e17"),
    use_container_width=True
)
st.markdown("---")

# ─────────────────────────────────────────────
# ROW 4: EXPLAINABILITY  +  COUNTERFACTUALS
# ─────────────────────────────────────────────
st.subheader("🧾 Explainability — Latest Event")
col_exp, col_cf = st.columns(2)

with col_exp:
    st.caption("Top deviating baseline features (|z| × weight)")
    top_feats = last.get("top_deviating_features", None)
    z_scores  = last.get("z_scores", None)

    if isinstance(top_feats, list) and len(top_feats) > 0:
        feat_df = pd.DataFrame(top_feats)
        bar = alt.Chart(feat_df).mark_bar().encode(
            x=alt.X("contribution:Q", axis=alt.Axis(labelColor="#6b7280")),
            y=alt.Y("feature:N", sort="-x", axis=alt.Axis(labelColor="#c9d1d9")),
            color=alt.when(alt.datum.z > 0).then(alt.value("#ef4444")).otherwise(alt.value("#3b82f6")),
            tooltip=["feature", "z", "weight", "contribution"]
        ).properties(height=150).configure_view(strokeOpacity=0).configure(background="#0a0e17")
        st.altair_chart(bar, use_container_width=True)
    else:
        st.info("No feature deviation data yet (baseline may not be promoted).")

    if isinstance(z_scores, dict) and z_scores:
        with st.expander("Full z-score table"):
            zdf = pd.DataFrame([{"feature": k, "z": round(v, 3)} for k, v in z_scores.items()])
            st.dataframe(zdf, use_container_width=True, hide_index=True)

with col_cf:
    st.caption("🔮 Counterfactuals — what would make this traffic benign?")
    if show_counterfactuals:
        cfs = last.get("counterfactuals", None)
        if isinstance(cfs, list) and len(cfs) > 0:
            for cf in cfs:
                feat    = cf.get("feature", "?")
                current = cf.get("current", 0)
                mn, mx  = cf.get("suggested_range", [0, 1])
                delta   = cf.get("delta_needed", 0)
                closest = cf.get("closest_suggested_value", 0)
                span    = max(mx - mn, 1e-6)
                cur_pct = max(0, min((current - mn) / (span * 2), 1))
                direction = "▼ reduce" if delta < 0 else "▲ increase"
                color     = "#ef4444" if abs(delta) > span * 0.1 else "#39d353"

                st.markdown(f"""
                <div class="cf-row">
                  <div class="cf-label">
                    <b style="color:#c9d1d9">{feat}</b> &nbsp;
                    <span style="color:{color}">{direction} by {abs(delta):.2f}</span> &nbsp;
                    <span style="color:#4b5563">current={current:.2f} → suggest={closest:.2f}</span>
                  </div>
                  <div style="display:flex;gap:4px;align-items:center">
                    <span style="font-size:0.7rem;color:#4b5563;width:50px">min {mn:.1f}</span>
                    <div class="cf-bar-bg" style="flex:1">
                      <div class="cf-bar-fill" style="width:{int(cur_pct*100)}%;background:{color}"></div>
                    </div>
                    <span style="font-size:0.7rem;color:#4b5563;width:50px">max {mx:.1f}</span>
                  </div>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.info("Counterfactuals available once baseline is promoted (≥50 benign samples).")
    else:
        st.info("Enable 'Show Counterfactuals Panel' in the sidebar.")

st.markdown("---")

# ─────────────────────────────────────────────
# ROW 4.5: LLM AI INTELLIGENCE PANEL  ★ NEW ★
# ─────────────────────────────────────────────

# ── Always find the most recent ATTACK/SILENCE event for LLM data ──────────
# This ensures the panel STAYS visible even after traffic returns to BENIGN.
_ai_record = None
for _ev in reversed(events):
    if _ev.get("label") in ("ATTACK", "SILENCE") and _ev.get("llm_narrative"):
        _ai_record = _ev
        break
# Fallback: any attack event even without LLM data (rule-based fallback mode)
if _ai_record is None:
    for _ev in reversed(events):
        if _ev.get("label") in ("ATTACK", "SILENCE"):
            _ai_record = _ev
            break

if _ai_record is not None:
    llm_narrative    = _ai_record.get("llm_narrative") or ""
    llm_exec_summary = _ai_record.get("llm_exec_summary") or ""
    next_stage       = _ai_record.get("next_stage")
    playbook         = _ai_record.get("playbook")
    llm_powered      = _ai_record.get("llm_powered", False)
    _ai_attack       = _ai_record.get("attack_type") or "Unknown"
    _ai_ts           = str(_ai_record.get("timestamp", ""))[:19].replace("T", " ")
    _is_historical   = _ai_record.get("label") not in (label_now,)  # show badge if not current event
else:
    llm_narrative    = ""
    llm_exec_summary = ""
    next_stage       = None
    playbook         = None
    llm_powered      = False
    _ai_attack       = "—"
    _ai_ts           = "—"
    _is_historical   = False

# ── Build header badges ─────────────────────────────────────────────────────
_ai_badge = (
    '<span style="background:#1a0a2e;border:1px solid #a855f7;color:#d8b4fe;'
    'font-family:Share Tech Mono,monospace;font-size:0.75rem;padding:3px 10px;'
    'border-radius:12px;margin-left:10px">🤖 AI-Enhanced</span>'
    if llm_powered else
    '<span style="background:#1a1a1a;border:1px solid #374151;color:#6b7280;'
    'font-family:Share Tech Mono,monospace;font-size:0.75rem;padding:3px 10px;'
    'border-radius:12px;margin-left:10px">⚙ Rule-Based Fallback</span>'
)
_hist_badge = (
    f'<span style="background:#1a1205;border:1px solid #f59e0b;color:#fcd34d;'
    f'font-family:Share Tech Mono,monospace;font-size:0.72rem;padding:2px 8px;'
    f'border-radius:12px;margin-left:8px">📂 Showing last attack: {_ai_attack} · {_ai_ts} UTC</span>'
    if _is_historical and _ai_record is not None else ""
)

st.markdown(
    '<h3 style="display:inline">🤖 AI Intelligence</h3>' + _ai_badge + _hist_badge,
    unsafe_allow_html=True
)
st.caption("LLM-powered threat analysis, next-stage prediction, and response playbook. Persists until a newer attack is detected.")
st.markdown("")

if _ai_record is None:
    # No attack events at all yet
    st.markdown(
        '<div style="background:#0d1117;border:1px solid #1f2a3a;border-radius:8px;'
        'padding:24px;text-align:center">'
        '<div style="color:#a855f7;font-size:2rem;margin-bottom:8px">🤖</div>'
        '<div style="color:#c9d1d9;font-size:1rem;font-weight:600;margin-bottom:4px">AI Intelligence Ready</div>'
        '<div style="color:#6b7280;font-size:0.85rem">Run an attack simulation from the sidebar — '
        'AI narratives, kill chain predictions and response playbooks will appear here instantly.</div>'
        '</div>',
        unsafe_allow_html=True
    )
else:
    ai_col1, ai_col2, ai_col3 = st.columns([2, 1.5, 1.5])

    # ── Analyst Narrative ─────────────────────────────────────────────
    with ai_col1:
        st.markdown(
            '<div style="background:#0d1117;border:1px solid #1f2a3a;border-left:4px solid #a855f7;'
            'border-radius:8px;padding:16px 18px;margin-bottom:10px">',
            unsafe_allow_html=True
        )
        st.caption("🔍 Analyst Narrative")
        if llm_narrative:
            st.markdown(
                f'<p style="color:#e2e8f0;font-size:1.05rem;line-height:1.6;margin:0">'
                f'<span style="color:#a855f7;font-weight:700">▶</span> {llm_narrative}</p>',
                unsafe_allow_html=True
            )
        else:
            st.info("Narrative pending — trigger an attack to generate.")

        if llm_exec_summary:
            st.markdown("<br>", unsafe_allow_html=True)
            st.caption("📋 Executive Summary")
            st.markdown(
                f'<p style="color:#94a3b8;font-size:0.92rem;font-style:italic;margin:0">{llm_exec_summary}</p>',
                unsafe_allow_html=True
            )
        st.markdown('</div>', unsafe_allow_html=True)

    # ── Next-Stage Prediction ─────────────────────────────────────────
    with ai_col2:
        st.markdown(
            '<div style="background:#0d1117;border:1px solid #1f2a3a;border-left:4px solid #f97316;'
            'border-radius:8px;padding:16px 18px">',
            unsafe_allow_html=True
        )
        st.caption("🔮 Kill Chain Prediction")
        if next_stage:
            ns_name  = next_stage.get("next_stage", "?")
            ns_pct   = next_stage.get("probability", 0)
            ns_eta   = next_stage.get("eta_minutes", "?")
            ns_urg   = next_stage.get("urgency", "MEDIUM")
            ns_watch = next_stage.get("watch_for", [])
            ns_rat   = next_stage.get("llm_rationale", "")
            urg_color = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#f59e0b"}.get(ns_urg, "#6b7280")
            bar_color = "#ef4444" if ns_pct >= 70 else ("#f97316" if ns_pct >= 50 else "#f59e0b")

            st.markdown(
                f'<div style="color:{urg_color};font-size:0.8rem;font-weight:700;margin-bottom:6px">'
                f'⚠ URGENCY: {ns_urg}</div>'
                f'<div style="color:#c9d1d9;font-size:0.95rem;font-weight:600;margin-bottom:8px">'
                f'{ns_name}</div>'
                f'<div style="display:flex;justify-content:space-between;font-size:0.75rem;color:#6b7280">'
                f'<span>Probability</span>'
                f'<span style="color:{bar_color};font-weight:700">{ns_pct}%</span></div>'
                f'<div style="background:#1f2937;border-radius:4px;height:8px;margin-top:3px;margin-bottom:6px">'
                f'<div style="width:{ns_pct}%;background:{bar_color};height:8px;border-radius:4px"></div></div>'
                f'<div style="color:#6b7280;font-size:0.78rem">ETA: '
                f'<span style="color:#c9d1d9">{ns_eta} min</span></div>',
                unsafe_allow_html=True
            )
            if ns_rat:
                st.markdown(
                    f'<div style="color:#8b949e;font-size:0.78rem;font-style:italic;'
                    f'border-top:1px solid #1f2a3a;margin-top:8px;padding-top:8px">'
                    f'🧠 {ns_rat}</div>',
                    unsafe_allow_html=True
                )
            if ns_watch:
                st.markdown("<br>", unsafe_allow_html=True)
                st.caption("Watch for:")
                for w in ns_watch[:3]:
                    st.markdown(f'<div style="color:#6b7280;font-size:0.75rem">• {w}</div>', unsafe_allow_html=True)
        else:
            st.info("Prediction available for ATTACK events with kill chain stage.")
        st.markdown('</div>', unsafe_allow_html=True)

    # ── Response Playbook ─────────────────────────────────────────────
    with ai_col3:
        st.markdown(
            '<div style="background:#0d1117;border:1px solid #1f2a3a;border-left:4px solid #39d353;'
            'border-radius:8px;padding:16px 18px">',
            unsafe_allow_html=True
        )
        st.caption("📋 Response Playbook")
        if playbook:
            sev       = playbook.get("severity", "MEDIUM")
            pb_steps  = playbook.get("steps", [])
            sev_color = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#f59e0b", "LOW": "#39d353"}.get(sev, "#6b7280")
            st.markdown(
                f'<div style="color:{sev_color};font-size:0.78rem;font-weight:700;margin-bottom:8px">'
                f'■ {sev} SEVERITY</div>',
                unsafe_allow_html=True
            )
            for step in pb_steps:
                st.markdown(
                    f'<div style="color:#c9d1d9;font-size:0.78rem;padding:4px 0;'
                    f'border-bottom:1px solid #1f2a3a">{step}</div>',
                    unsafe_allow_html=True
                )
        else:
            st.info("Playbook available once an attack is detected.")
        st.markdown('</div>', unsafe_allow_html=True)

st.markdown("---")

# ─────────────────────────────────────────────
# ROW 5: SOC EXPLANATIONS  +  MITRE ATT&CK
# ─────────────────────────────────────────────
col_soc, col_mitre = st.columns(2)

with col_soc:
    st.subheader("🛡️ SOC Signal Explanations")
    exps = last.get("explanations", [])
    if isinstance(exps, list) and exps:
        st.json(exps)
    else:
        st.info("No SOC signals triggered.")

with col_mitre:
    st.subheader("🎯 MITRE ATT&CK Mapping")
    mitre = last.get("mitre_attack", [])
    if isinstance(mitre, list) and mitre:
        for m in mitre:
            tactic    = m.get("tactic", "")
            technique = m.get("technique", "")
            name      = m.get("name", "")
            css       = KC_CSS.get(tactic, "kc-unknown")
            st.markdown(
                f'<span class="kc-badge {css}">{tactic}</span> '
                f'<code style="background:#161b22;padding:2px 6px;border-radius:4px">{technique}</code> '
                f'<span style="color:#c9d1d9">{name}</span>',
                unsafe_allow_html=True
            )
    else:
        st.info("No MITRE techniques mapped for latest event.")

st.markdown("---")

# ─────────────────────────────────────────────
# ROW 6: ONLINE BASELINE
# ─────────────────────────────────────────────
st.subheader("📌 Online Baseline (Multivariate EMA)")

if baseline_info and isinstance(baseline_info, dict):
    feats     = baseline_info.get("baseline_features", [])
    bmean     = baseline_info.get("baseline_mean")
    smean     = baseline_info.get("shadow_mean")
    scount    = baseline_info.get("shadow_count", 0)
    remaining = baseline_info.get("samples_until_promotion", 0)
    bh        = baseline_info.get("baseline_health", {})

    health_color = {"GREEN": "🟢", "YELLOW": "🟡", "RED": "🔴", "BOOTSTRAP": "⚪"}.get(
        bh.get("status", "BOOTSTRAP"), "⚪"
    )
    pg        = baseline_info.get("poison_guard", {})
    pg_blocks = pg.get("blocked_promotions", 0)
    pg_drift  = pg.get("last_blocked_drift")
    pg_icon   = "🔴" if pg_blocks > 0 else "🟢"

    b1, b2, b3, b4, b5 = st.columns(5)
    b1.metric("Shadow Samples",  scount)
    b2.metric("Until Promotion", remaining)
    b3.metric("Baseline Active", "Yes" if bmean is not None else "No")
    b4.metric("Health", f'{health_color} {bh.get("status","BOOTSTRAP")} ({bh.get("score",0)})')
    b5.metric("Poison Blocks",   f"{pg_icon} {pg_blocks}")

    if pg_blocks > 0:
        import datetime as _dt
        last_ts = pg.get("last_blocked_at")
        last_ts_str = (
            _dt.datetime.utcfromtimestamp(last_ts).strftime("%Y-%m-%d %H:%M:%S UTC")
            if last_ts else "unknown"
        )
        st.warning(
            f"⚠️ **Baseline Poisoning Attempt Detected** — "
            f"{pg_blocks} promotion(s) blocked. "
            f"Last blocked drift: **{pg_drift}x** max relative feature change "
            f"(threshold: {pg.get('threshold_sigma', 1.5)}x) "
            f"at {last_ts_str}. "
            f"Shadow baseline was reset each time. Active baseline is unaffected."
        )

    with st.expander("Baseline vectors + health details"):
        hc1, hc2, hc3 = st.columns(3)
        with hc1:
            st.caption("Active baseline mean")
            if bmean:
                st.dataframe(pd.DataFrame({"feature": feats, "mean": bmean}), hide_index=True)
            else:
                st.info("Not promoted yet.")
        with hc2:
            st.caption("Shadow (quarantine) mean")
            if smean:
                st.dataframe(pd.DataFrame({"feature": feats, "mean": smean}), hide_index=True)
            else:
                st.info("Not initialised.")
        with hc3:
            st.caption("Health metrics")
            st.json({
                "accept_rate_ema":      round(bh.get("accept_rate_ema", 0), 4),
                "drift_ema":            round(bh.get("drift_ema", 0), 4),
                "sigma_median":         bh.get("sigma_median"),
                "sigma_min":            bh.get("sigma_min"),
                "poison_blocked_total": pg_blocks,
                "poison_last_drift":    pg_drift,
                "poison_threshold_s":   pg.get("threshold_sigma", 4.0),
            })

st.markdown("---")

# ─────────────────────────────────────────────
# ROW 7: SILENCE INTELLIGENCE
# ─────────────────────────────────────────────
if show_silence:
    st.subheader("🔕 Silence Intelligence")

    sil_status = silence_map_data.get("status", {}) if silence_map_data else {}
    ss1, ss2, ss3, ss4, ss5 = st.columns(5)
    ss1.metric("Tracked Hosts",   sil_status.get("tracked_sources", 0))
    ss2.metric("Active Hosts",    sil_status.get("active_hosts", 0))
    ss3.metric("Silent Hosts",    sil_status.get("silent_hosts", 0))
    ss4.metric("Active Episodes", sil_status.get("active_count", 0))
    ss5.metric("Critical Silence",sil_status.get("critical_count", 0))

    col_map, col_eps = st.columns(2)

    with col_map:
        st.caption("📡 Live Host Activity Map")
        hosts = silence_map_data.get("hosts", []) if silence_map_data else []
        if hosts:
            map_df2 = pd.DataFrame(hosts)
            show_cols2 = [c for c in [
                "source", "subnet", "status", "silence_duration_sec",
                "last_pps", "unexpected_silence", "silence_ratio"
            ] if c in map_df2.columns]

            def colour_status(val):
                if val == "SILENT": return "background-color:#3b0000;color:#fca5a5"
                if val == "ACTIVE": return "background-color:#0a1a0a;color:#6ee7b7"
                return "background-color:#1a1a2e;color:#9ca3af"

            st.dataframe(
                map_df2[show_cols2].style.applymap(colour_status, subset=["status"]),
                use_container_width=True, hide_index=True
            )
        else:
            st.info("No hosts tracked yet. Start the traffic listener.")

    with col_eps:
        st.caption("⏱ Active Silence Episodes")
        episodes = silence_eps_data.get("active", []) if silence_eps_data else []
        if episodes:
            for ep in episodes:
                sev = ep.get("severity", "NONE")
                src = ep.get("source", "?")
                dur = ep.get("duration_human", "?")
                sev_color = {"CRITICAL": "#ef4444", "HIGH": "#f97316",
                             "MEDIUM":   "#f59e0b", "LOW": "#6b7280"}.get(sev, "#6b7280")
                st.markdown(f"""
                <div class="silence-episode-card">
                  <span style="color:{sev_color};font-weight:700">[{sev}]</span>
                  &nbsp; {src} &nbsp;
                  <span style="color:#6b7280">silent for</span>
                  &nbsp; <span style="color:#c9d1d9">{dur}</span>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.success("🟢 No active silence episodes.")

    st.caption("🔗 Recent Silence↔Attack Correlations")
    correlations = []
    for r in df.tail(20).to_dict("records"):
        si = r.get("silence_intel")
        if isinstance(si, dict):
            for c in si.get("correlations", []):
                correlations.append(c)

    if correlations:
        for c in correlations[-5:]:
            pattern  = c.get("pattern", "?")
            severity = c.get("severity", "?")
            conf     = c.get("confidence", 0)
            desc     = c.get("description", "")
            sev_color = {"CRITICAL": "#ef4444", "HIGH": "#f97316",
                         "MEDIUM":   "#f59e0b", "LOW": "#6b7280"}.get(severity, "#6b7280")
            st.markdown(f"""
            <div class="correlation-card">
              <span style="color:{sev_color};font-weight:700">[{severity}]</span>
              &nbsp; <span style="color:#d8b4fe">{pattern}</span>
              &nbsp; <span style="color:#6b7280">conf={conf:.0f}%</span>
              <br><span style="color:#8b949e;font-size:0.72rem">{desc}</span>
            </div>
            """, unsafe_allow_html=True)
    else:
        st.info("No silence correlations detected yet.")

    st.markdown("---")

# ─────────────────────────────────────────────
# ROW 8: EVENT TABLE
# ─────────────────────────────────────────────
st.subheader("📋 Event Log (Last 30)")

display_cols = [c for c in [
    "timestamp", "label", "attack_type", "kill_chain_stage",
    "anomaly_score", "mahal_distance", "confidence",
    "session_risk_score", "risk_level", "incident_id", "source"
] if c in df.columns]

def colour_label(val):
    if val == "ATTACK":  return "background-color: #3b0000; color: #fca5a5"
    if val == "SILENCE": return "background-color: #2d2200; color: #fde68a"
    return "background-color: #0a1a0a; color: #6ee7b7"

styled = (
    df[display_cols]
    .tail(30).iloc[::-1]
    .style.applymap(colour_label, subset=["label"])
)
st.dataframe(styled, use_container_width=True, hide_index=True)

# ─────────────────────────────────────────────
# OPTIONAL: RAW JSON
# ─────────────────────────────────────────────
if show_raw_json:
    st.subheader("🔍 Raw JSON (Latest Event)")
    st.json(last.to_dict())

# ─────────────────────────────────────────────
# FOOTER
# ─────────────────────────────────────────────
st.caption(
    "LogSentinel © Hybrid AI SOC  |  "
    "Autoencoder + Classifier + SOC Rules + EMA Baseline + Incident Chaining + XAI Counterfactuals + "
    "Silence Fingerprinting + GeoIP Intelligence + PDF Forensic Reports"
)