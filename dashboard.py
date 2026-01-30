# dashboard.py
import streamlit as st
import pandas as pd
import requests
from streamlit_autorefresh import st_autorefresh
import altair as alt

# ---------------- PAGE CONFIG ----------------
st.set_page_config(
    page_title="LogSentinel SOC Dashboard",
    layout="wide",
    page_icon="🛰️"
)

# ---------------- AUTO REFRESH ----------------
st_autorefresh(interval=2000, key="logsentinel_refresh")

API_RESULTS_URL = "http://127.0.0.1:8000/results"
API_BASELINE_URL = "http://127.0.0.1:8000/baseline"

# ---------------- HEADER ----------------
st.title("🛰️ LogSentinel – Live SOC Dashboard")
st.success("🟢 Live Monitoring Active")

# ---------------- FETCH DATA ----------------
try:
    response = requests.get(API_RESULTS_URL, timeout=3)
    events = response.json()
except Exception as e:
    st.error(f"❌ API not reachable: {e}")
    st.stop()


# ---------------- FETCH BASELINE STATE ----------------
try:
    bresp = requests.get(API_BASELINE_URL, timeout=3)
    baseline_info = bresp.json()
except Exception:
    baseline_info = None

if not events:
    st.warning("No security events detected yet.")
    st.stop()

if isinstance(events, dict):
    events = [events]

df = pd.DataFrame(events)

# ---------------- NUMERIC CLEANUP ----------------
numeric_cols = ["anomaly_score", "confidence", "mahal_distance"]
for col in numeric_cols:
    if col not in df.columns:
        df[col] = 0.0
    df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)

for col in ["label", "attack_type", "timestamp"]:
    if col not in df.columns:
        df[col] = "N/A"

# ---------------- ATTACK TYPE MAP ----------------
attack_map = {
    0: "BENIGN",
    1: "DoS",
    2: "Port Scan",
    3: "Botnet",
    4: "Data Exfiltration",
    5: "C2 Activity"
}

def map_attack_type(val):
    if isinstance(val, int):
        return attack_map.get(val, f"Unknown({val})")
    return str(val)

df["attack_type"] = df["attack_type"].apply(map_attack_type)

# ---------------- SOC + AI JOINT PROBABILITY FUSION ----------------
def soc_ai_fusion(row):
    # If it's not an attack, don't assign an attack type
    if str(row.get("label", "")).upper() != "ATTACK":
        return None

    ai_attack = row.get("attack_type", None)
    score = float(row.get("anomaly_score", 0.0))

    # SOC heuristics (demo logic)
    soc_probs = {
        "Port Scan": 0.9 if score < 6000 else 0.1,
        "DoS": 0.9 if score > 12000 else 0.1
    }

    # AI soft confidence
    ai_probs = {
        "Port Scan": 0.7 if ai_attack == "Port Scan" else 0.3,
        "DoS": 0.7 if ai_attack == "DoS" else 0.3
    }

    joint = {k: soc_probs[k] * ai_probs[k] for k in soc_probs}
    return max(joint, key=joint.get)

df["final_attack_type"] = df.apply(
    lambda r: r["attack_type"] if str(r["label"]).upper() == "ATTACK" else "None",
    axis=1
)



# ---------------- LAST EVENT ----------------
last = df.iloc[-1]

# ---------------- METRICS ----------------
c1, c2, c3, c4, c5, c6 = st.columns(6)
c1.metric("Total Events", len(df))
c2.metric("Last Anomaly Score", round(float(last["anomaly_score"]), 4))
c3.metric("Last Label", str(last["label"]))
c4.metric("Confidence", f'{int(float(last["confidence"]))}%')
c5.metric("Final Attack Type", str(last["final_attack_type"]))
c6.metric("Mahalanobis Distance", round(float(last.get("mahal_distance", 0.0)), 4))

# ---------------- EXPLAINABILITY (LATEST EVENT) ----------------
st.subheader("🧾 Explainability (Latest Event)")

top_feats = last.get("top_deviating_features", None)
z_scores = last.get("z_scores", None)

cA, cB = st.columns(2)
with cA:
    st.caption("Top deviating baseline features (ranked by |z| × weight)")
    if isinstance(top_feats, list) and len(top_feats) > 0:
        st.dataframe(pd.DataFrame(top_feats), use_container_width=True)
    else:
        st.info("No deviation breakdown available yet (baseline may not be promoted).")

with cB:
    st.caption("Z-scores (normalized deviations)")
    if isinstance(z_scores, dict) and len(z_scores) > 0:
        # show as table for readability
        zdf = pd.DataFrame([{"feature": k, "z": v} for k, v in z_scores.items()]).sort_values("z", ascending=False)
        st.dataframe(zdf, use_container_width=True)
        with st.expander("Raw z_scores JSON"):
            st.json(z_scores)
    else:
        st.info("No z-scores available yet (baseline may not be promoted).")

# ---------------- ONLINE BASELINE (EMA + QUARANTINE) ----------------
# ---------------- ONLINE BASELINE (EMA + QUARANTINE) ----------------
st.subheader("📌 Online Baseline (Multivariate EMA)")

if baseline_info and isinstance(baseline_info, dict):
    feats = baseline_info.get("baseline_features", [])
    bmean = baseline_info.get("baseline_mean")
    smean = baseline_info.get("shadow_mean")
    scount = baseline_info.get("shadow_count", 0)
    remaining = baseline_info.get("samples_until_promotion", 0)
    bh = baseline_info.get("baseline_health")

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Shadow Samples", scount)
    m2.metric("Samples Until Promotion", remaining)
    m3.metric("Baseline Promoted", "Yes" if bmean is not None else "No")
    if bh and isinstance(bh, dict):
        m4.metric("Baseline Health", f"{bh.get('status','N/A')} ({bh.get('score','-')})")
    else:
        m4.metric("Baseline Health", "BOOTSTRAP")

    with st.expander("Baseline Health Details"):
        if bh and isinstance(bh, dict):
            st.write({
                "status": bh.get("status"),
                "score": bh.get("score"),
                "accept_rate_ema": bh.get("accept_rate_ema"),
                "drift_ema": bh.get("drift_ema"),
                "sigma_median": bh.get("sigma_median"),
                "sigma_min": bh.get("sigma_min"),
            })
        else:
            st.info("Health details unavailable (baseline not promoted yet).")

    cA, cB = st.columns(2)
    with cA:
        st.caption("Current baseline mean (active)")
        if bmean is None:
            st.info("Baseline not promoted yet (still bootstrapping).")
        else:
            st.dataframe(pd.DataFrame({"feature": feats, "mean": bmean}), use_container_width=True)

    with cB:
        st.caption("Shadow baseline mean (quarantined)")
        if smean is None:
            st.info("Shadow baseline not initialized yet.")
        else:
            st.dataframe(pd.DataFrame({"feature": feats, "mean": smean}), use_container_width=True)
else:
    st.info("Baseline state not available (update API or check /baseline endpoint).")

# ---------------- SEVERITY BANNER ----------------
if last["label"] == "ATTACK":
    st.error(f"🚨 ACTIVE THREAT: {last['final_attack_type']}")
elif last["label"] == "SILENCE":
    st.warning("🕳️ NETWORK SILENCE DETECTED")
else:
    st.success("✅ NETWORK BEHAVIOR NORMAL")

# ---------------- TIMELINE ----------------
st.subheader("📈 Anomaly Score Timeline (Last 50 Events)")
chart_data = df.tail(50)

line_chart = alt.Chart(chart_data).mark_line(point=True).encode(
    x="timestamp:T",
    y="anomaly_score:Q",
    tooltip=["timestamp", "anomaly_score", "mahal_distance", "final_attack_type", "label"],
    color=alt.condition(
        alt.datum.label == "ATTACK",
        alt.value("red"),
        alt.value("limegreen")
    )
)

st.altair_chart(line_chart, use_container_width=True)

# ---------------- EVENT TABLE ----------------
st.subheader("📋 Event Summary")
display_cols = [
    "timestamp",
    "label",
    "attack_type",
    "final_attack_type",
    "anomaly_score",
    "mahal_distance",
    "confidence"
]
display_cols = [c for c in display_cols if c in df.columns]

st.dataframe(
    df[display_cols].tail(25).iloc[::-1],
    use_container_width=True
)

# ---------------- SOC EXPLANATIONS ----------------
st.subheader("🛡️ SOC Signal Explanations (Latest Event)")
if "explanations" in last and isinstance(last["explanations"], list) and last["explanations"]:
    st.json(last["explanations"])
else:
    st.info("No SOC signals triggered.")

# ---------------- MITRE ATT&CK ----------------
st.subheader("🎯 MITRE ATT&CK Mapping (Latest Event)")
if "mitre_attack" in last and isinstance(last["mitre_attack"], list) and last["mitre_attack"]:
    st.json(last["mitre_attack"])
else:
    st.info("No MITRE ATT&CK techniques mapped.")

# ---------------- FOOTER ----------------
st.caption(
    "LogSentinel © Hybrid AI SOC | Autoencoder + Classifier + SOC Joint Probability Fusion"
)