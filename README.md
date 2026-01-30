# LogSentinel 🔐
Poison-resilient online anomaly detection for network security (autoencoder + SOC rules + quarantined baseline + weighted Mahalanobis gate + silence-aware blocking).

---

## What it does
- Detects anomalous traffic using an **Autoencoder** (reconstruction error).
- Adds interpretable **SOC rules** (Port Scan / DoS / Exfil).
- Learns a **safe online baseline**:
  - New “normal” first goes into a **Shadow (quarantine) baseline**
  - Promoted only after **N trusted samples**
- Blocks baseline poisoning with a **Feature-Weighted Mahalanobis trust gate**
- **Silence-aware**: never learns from inactivity windows (prevents baseline collapse)

---

## Project Structure
- `api.py` → FastAPI backend (predict + results + baseline)
- `dashboard.py` → Streamlit SOC dashboard (results + baseline tables)
- `app.py` → Streamlit attack simulator (optional)

Model files (must exist beside API script):
- `scaler.pkl`
- `logsentinel_base.h5` (autoencoder)
- `unsw_classifier_adaptive.h5` (classifier)

---

## Setup
```bash
python -m venv venv
# Windows
venv\Scripts\activate
# Linux/Mac
# source venv/bin/activate

pip install -r requirements.txt
