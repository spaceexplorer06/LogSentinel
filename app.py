import streamlit as st
import requests
import random

st.set_page_config(
    page_title="LogSentinel – Attack Simulation Console",
    layout="wide"
)

API_URL = "http://127.0.0.1:8000/predict"

st.title("🎯 LogSentinel – Attack Simulation Console")
st.caption("Simulate cyber attacks → AI detection → SOC dashboard")

st.markdown("""
This console is used to **simulate attacks** when live traffic is unavailable.
Each action sends a realistic feature vector into the AI engine.
""")

# ---------------- FEATURE TEMPLATES ----------------
def send(features, label):
    r = requests.post(API_URL, json={"log": features})
    if r.status_code == 200:
        st.success(f"{label} sent successfully")
        st.json(r.json())
    else:
        st.error("API error")

# ---------------- BUTTONS ----------------
c1, c2, c3, c4 = st.columns(4)

with c1:
    if st.button("🔴 Simulate Port Scan", use_container_width=True):
        features = [
            400,        # req_count
            120,        # unique_dst_ports
            20000,      # bytes_per_second
            80,         # packets_per_second
            0.002,
            0.001,
            380,
            0.75,
            5,
            0.0
        ]
        send(features, "Port Scan")

with c2:
    if st.button("🟠 Simulate Packet Flood", use_container_width=True):
        features = [
            1200,
            5,
            2_000_000,
            400,
            0.0005,
            0.0002,
            1100,
            0.05,
            5,
            0.0
        ]
        send(features, "Packet Flood")

with c3:
    if st.button("🕳️ Simulate Network Silence", use_container_width=True):
        features = [0] * 10
        send(features, "Silence")

with c4:
    if st.button("🟢 Simulate Normal Traffic", use_container_width=True):
        features = [
            60,
            3,
            8000,
            12,
            0.02,
            0.01,
            55,
            0.01,
            5,
            0.0
        ]
        send(features, "Normal Traffic")

# ---------------- MANUAL MODE ----------------
st.divider()
st.subheader("🧪 Manual Feature Injection (Advanced)")

manual = st.text_area(
    "Paste feature vector (comma‑separated)",
    height=120,
    placeholder="req_count, unique_dst_ports, bytes_per_second, ..."
)

if st.button("Analyze Custom Vector"):
    try:
        features = [float(x.strip()) for x in manual.split(",")]
        send(features, "Custom Vector")
    except:
        st.error("Invalid feature format")
