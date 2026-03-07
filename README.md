# LogSentinel SOC API

![Python](https://img.shields.io/badge/python-3.10+-blue) ![FastAPI](https://img.shields.io/badge/FastAPI-0.100.0-lightgrey) ![License](https://img.shields.io/badge/license-MIT-green)

**LogSentinel SOC API** is a Python-based Security Operations Center (SOC) service for **real-time log anomaly detection**. It uses a hybrid approach combining baseline analytics, Mahalanobis distance, and silent breach detection to monitor satellite and defense communication systems.  

---

## 🚀 Features

- **Log ingestion via API** (`POST /ingest`)
- **Real-time anomaly detection**:
  - Baseline deviation detection  
  - Mahalanobis distance detection  
  - Silent log inactivity/breach detection  
- **FastAPI-based architecture** for high performance  
- **Pretrained ML models** for robust prediction  
- **JSON API responses** for easy integration with dashboards  

---

## 🛠️ Tech Stack

- Python 3.10+  
- [FastAPI](https://fastapi.tiangolo.com/)  
- [TensorFlow/Keras](https://www.tensorflow.org/)  
- NumPy & Pandas  
- Joblib (for model/scaler serialization)  
- Uvicorn (ASGI server)  

---

## ⚡ Installation

1. **Clone the repository**

```bash
git clone https://github.com/spaceexplorer06/LogSentinel
cd LogSentinel
code .
