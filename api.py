from fastapi import FastAPI
from pydantic import BaseModel
import numpy as np
from tensorflow.keras.models import load_model
from datetime import datetime
import joblib
import os
import time
import sqlite3
import json
import threading

# ================= ENV =================
os.environ["TF_ENABLE_ONEDNN_OPTS"] = "0"

app = FastAPI(title="LogSentinel SOC API")

# ================= SILENCE ENGINE =================
from silence_engine import SilenceEngine
silence = SilenceEngine()

# ================= GEO IP TRACKER =================
from geo_tracker import enrich_record as geo_enrich

# ================= LLM EXPLAINER =================
from llm_explainer import enrich_with_llm, llm_status

# ================= LOAD MODELS =================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

scaler = joblib.load(os.path.join(BASE_DIR, "scaler.pkl"))
autoencoder = load_model(os.path.join(BASE_DIR, "logsentinel_base.h5"), compile=False)
classifier = load_model(os.path.join(BASE_DIR, "unsw_classifier_adaptive.h5"), compile=False)

INPUT_DIM = autoencoder.input_shape[1]

# ================= FEATURES =================
FEATURE_NAMES = [
    "req_count",
    "unique_dst_ports",
    "bytes_per_second",
    "packets_per_second",
    "mean_iat",
    "std_iat",
    "tcp_flags",
    "rst_ratio",
    "flow_duration",
    "silence_ratio"
]

# ---------- BASELINE FEATURES (MULTIVARIATE) ----------
BASELINE_FEATURES = [
    "unique_dst_ports",
    "rst_ratio",
    "flow_duration",
    "packets_per_second",
    "bytes_per_second",
    "mean_iat",
    "std_iat",
]
BASELINE_IDX = [FEATURE_NAMES.index(f) for f in BASELINE_FEATURES]
PPS_IN_BASELINE = BASELINE_FEATURES.index("packets_per_second")

# ---------- FEATURE-WEIGHTED MAHALANOBIS ----------
BASELINE_WEIGHTS = {
    "unique_dst_ports": 2.0,
    "rst_ratio": 2.0,
    "flow_duration": 1.5,
    "packets_per_second": 0.7,
    "bytes_per_second": 0.7,
    "mean_iat": 1.0,
    "std_iat": 1.0,
}
WEIGHT_VEC = np.array([BASELINE_WEIGHTS[f] for f in BASELINE_FEATURES], dtype=np.float32)

# ================= SOC RULES =================
SOC_RULES = [
    {"name": "Port Scan", "conditions": {"unique_dst_ports": 40, "packets_per_second": 30}},
    {"name": "DoS", "conditions": {"packets_per_second": 200, "unique_dst_ports": 5}},
    {"name": "Data Exfiltration", "conditions": {"bytes_per_second": 1_000_000}},
]

# ================= MITRE MAP =================
MITRE_MAP = {
    "Port Scan": [
        {"tactic": "Reconnaissance", "technique": "T1046", "name": "Network Service Scanning"}
    ],
    "DoS": [
        {"tactic": "Impact", "technique": "T1499", "name": "Endpoint Denial of Service"}
    ],
    "Data Exfiltration": [
        {"tactic": "Exfiltration", "technique": "TA0010", "name": "Exfiltration (General)"}
    ],
    "Persistence (Low-and-Slow)": [
        {"tactic": "Persistence", "technique": "T1053", "name": "Scheduled Task/Job"},
        {"tactic": "Command and Control", "technique": "T1071", "name": "Application Layer Protocol"},
    ],
    "Network Silence": [
        {"tactic": "Defense Evasion", "technique": "T1562", "name": "Impair Defenses"},
    ],
}

# ================= KILL CHAIN STAGE ORDERING =================
# Used for incident chaining — higher index = later in kill chain
KILL_CHAIN_ORDER = {
    "Reconnaissance": 1,
    "Persistence": 2,
    "Command and Control": 3,
    "Exfiltration": 4,
    "Impact": 5,
}

# ================= ATTACK RISK WEIGHTS =================
# How much each attack type contributes to session risk score
ATTACK_RISK_WEIGHTS = {
    "Port Scan": 30,
    "DoS": 60,
    "Data Exfiltration": 70,
    "Persistence (Low-and-Slow)": 40,
    "Network Silence": 20,
    "Unknown": 35,
}

# ================= PAYLOAD =================
class LogPayload(BaseModel):
    log: list
    source: str = "real"

# ================= GLOBAL STATE =================
results = []

attack_context = {
    "last_attack_time": None,
    "last_attack_type": None
}

# ---------- ACTIVE BASELINE ----------
baseline_context = {
    "mean": None,
    "cov_inv": None,
    "scale": None,
    "last_update": None
}

# ---------- QUARANTINED BASELINE ----------
shadow_baseline = {
    "mean": None,
    "count": 0
}

# ---------- BASELINE HEALTH ----------
health_state = {
    "seen": 0,
    "accepted": 0,
    "accept_rate_ema": 0.0,
    "drift_ema": 0.0,
}
HEALTH_BETA = 0.05

# ---------- SESSION RISK SCORE ----------
# Rolling session risk (0–100) that accumulates from attack detections
session_risk = {
    "score": 0.0,          # current risk score (0–100)
    "ema_alpha": 0.15,     # how fast risk decays back to benign
    "last_attack_time": None,
    "decay_rate": 0.02,    # per-second decay when no attack is seen
}

# ---------- INCIDENT TRACKER ----------
# Groups temporally-related attack events into named incidents
INCIDENT_WINDOW_SEC = 300   # 5-minute window to group events into one incident
incident_state = {
    "active": None,         # current open incident dict or None
    "history": [],          # list of completed incidents
    "incident_counter": 0,
}

# ================= LEARNING PARAMS =================
EMA_ALPHA = 0.05
PROMOTION_COUNT = 50
LEARN_COOLDOWN = 600
MAHAL_THRESHOLD = 3.0

# ================= BASELINE POISON GUARD =================
# Maximum normalised distance the shadow mean may drift from the active
# baseline before promotion is blocked.  Expressed in units of baseline
# standard deviation (same scale as Mahalanobis distance).
#
# Attack scenario this prevents:
#   An adversary sends crafted-but-below-threshold traffic for ~4 minutes
#   (50 windows × 5 s).  Each window looks "BENIGN" so it passes
#   accepted_for_learning and gradually shifts the shadow mean.  On
#   promotion the new baseline treats the adversary's traffic as normal,
#   blinding the Mahalanobis detector to future attacks of the same kind.
#
# How the guard works:
#   Before promoting shadow → active we compute the normalised distance
#   between the shadow mean and the current active mean.  If it exceeds
#   POISON_DRIFT_THRESHOLD we reject the promotion, reset the shadow,
#   log a warning, and increment a tamper counter exposed on /baseline.
# Maximum per-feature relative change allowed between shadow mean and active
# baseline before promotion is blocked.  1.5 = 150% change in any single
# feature triggers the guard.  Tune down to 1.0 to be stricter.
POISON_DRIFT_THRESHOLD = 1.5   # relative change (dimensionless)
POISON_MIN_ACTIVE_SAMPLES = 10 # don't guard until active baseline is established

# Tamper counter — incremented on every blocked promotion
poison_guard_state = {
    "blocked_promotions": 0,
    "last_blocked_at": None,
    "last_blocked_drift": None,
}

# ================= SILENCE PARAMS =================
SILENCE_PPS_TH = 1.0
SILENCE_BPS_TH = 200.0
SILENCE_RATIO_TH = 0.8

# ================= UTILS =================
import requests

# ================= TELEGRAM ALERT =================
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "8214370814:AAHwZcyqjONZSwglH2waZkJwN-f7MHeDpS8")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "1714048754")

def send_telegram_alert(message: str):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    payload = {"chat_id": TELEGRAM_CHAT_ID, "text": message, "parse_mode": "HTML"}
    try:
        requests.post(url, json=payload, timeout=5)
    except Exception as e:
        print(f"[Telegram Alert Error] {e}")


def build_telegram_message(record: dict) -> str | None:
    label = record.get("label", "BENIGN")
    if label == "BENIGN":
        return None

    attack_type = record.get("attack_type") or "Unknown"
    confidence = record.get("confidence", 0)
    kill_chain = record.get("kill_chain_stage") or "N/A"
    timestamp = record.get("timestamp", datetime.utcnow().isoformat())
    source = record.get("source", "unknown")
    mahal = record.get("mahal_distance")
    anomaly_score = record.get("anomaly_score")
    risk_score = record.get("session_risk_score", 0)
    incident_id = record.get("incident_id")

    emoji = "🚨" if label == "ATTACK" else ("🔇" if label == "SILENCE" else "⚠️")

    lines = [
        f"{emoji} <b>LogSentinel SOC Alert</b> {emoji}",
        f"",
        f"🕒 <b>Time:</b> {timestamp} UTC",
        f"📡 <b>Source:</b> {source}",
        f"🏷️ <b>Label:</b> {label}",
        f"⚔️ <b>Attack Type:</b> {attack_type}",
        f"🔗 <b>Kill Chain Stage:</b> {kill_chain}",
        f"📊 <b>Confidence:</b> {confidence:.1f}%",
        f"🌡️ <b>Session Risk Score:</b> {risk_score:.0f}/100",
    ]

    if incident_id:
        lines.append(f"🔖 <b>Incident:</b> {incident_id}")

    if anomaly_score is not None and anomaly_score > 0:
        lines.append(f"📈 <b>Anomaly Score (MSE):</b> {anomaly_score:.6f}")
    if mahal is not None:
        lines.append(f"📐 <b>Mahalanobis Distance:</b> {mahal:.3f}")

    mitre = record.get("mitre_attack")
    if mitre:
        lines.append(f"")
        lines.append(f"🗺️ <b>MITRE ATT&amp;CK:</b>")
        for m in mitre:
            lines.append(f"  • [{m.get('technique')}] {m.get('name')} <i>({m.get('tactic')})</i>")

    top = record.get("top_deviating_features")
    if top:
        lines.append(f"")
        lines.append(f"🔍 <b>Top Deviating Features:</b>")
        for t in top[:3]:
            feat = t.get("feature", "?")
            z = t.get("z", 0.0)
            contrib = t.get("contribution", 0.0)
            direction = "▲" if z > 0 else "▼"
            lines.append(f"  {direction} {feat}: z={z:+.2f}, contrib={contrib:.2f}")

    explanations = record.get("explanations")
    if explanations:
        why = explanations[0].get("why", "")
        if why:
            lines.append(f"")
            lines.append(f"💡 <b>Why:</b> {why}")

    # ── LLM NARRATIVE ──
    narrative = record.get("llm_narrative")
    if narrative:
        lines.append(f"")
        lines.append(f"🤖 <b>AI Analysis:</b> {narrative}")

    exec_summary = record.get("llm_exec_summary")
    if exec_summary:
        lines.append(f"📋 <b>Exec Summary:</b> {exec_summary}")

    next_stage = record.get("next_stage")
    if next_stage:
        ns  = next_stage.get("next_stage", "?")
        pct = next_stage.get("probability", 0)
        eta = next_stage.get("eta_minutes", "?")
        lines.append(f"")
        lines.append(f"🔮 <b>Predicted Next:</b> {ns} ({pct}% · ETA {eta} min)")
        rationale = next_stage.get("llm_rationale")
        if rationale:
            lines.append(f"   ↳ <i>{rationale}</i>")

    llm_on = record.get("llm_powered", False)
    lines.append(f"")
    lines.append(f"<i>— LogSentinel Autonomous SOC {'| 🤖 AI-Enhanced' if llm_on else ''}</i>")
    return "\n".join(lines)


def py(v):
    if isinstance(v, (np.float32, np.float64)):
        return float(v)
    if isinstance(v, (np.int32, np.int64)):
        return int(v)
    return v


# ================= SQLITE PERSISTENCE =================
DB_PATH = os.path.join(BASE_DIR, "logsentinel_events.db")
_db_lock = threading.Lock()

def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                label TEXT,
                attack_type TEXT,
                kill_chain_stage TEXT,
                confidence REAL,
                anomaly_score REAL,
                mahal_distance REAL,
                session_risk_score REAL,
                incident_id TEXT,
                source TEXT,
                payload_json TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT UNIQUE,
                first_seen TEXT,
                last_seen TEXT,
                attack_types TEXT,
                kill_chain_stages TEXT,
                peak_risk REAL,
                event_count INTEGER,
                status TEXT
            )
        """)
        conn.commit()

def db_insert_event(record: dict):
    with _db_lock:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("""
                INSERT INTO events
                (timestamp, label, attack_type, kill_chain_stage, confidence,
                 anomaly_score, mahal_distance, session_risk_score, incident_id, source, payload_json)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """, (
                record.get("timestamp"),
                record.get("label"),
                record.get("attack_type"),
                record.get("kill_chain_stage"),
                record.get("confidence"),
                record.get("anomaly_score"),
                record.get("mahal_distance"),
                record.get("session_risk_score"),
                record.get("incident_id"),
                record.get("source"),
                json.dumps(record),
            ))
            conn.commit()

def db_upsert_incident(incident: dict):
    with _db_lock:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("""
                INSERT INTO incidents
                (incident_id, first_seen, last_seen, attack_types, kill_chain_stages, peak_risk, event_count, status)
                VALUES (?,?,?,?,?,?,?,?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    last_seen=excluded.last_seen,
                    attack_types=excluded.attack_types,
                    kill_chain_stages=excluded.kill_chain_stages,
                    peak_risk=excluded.peak_risk,
                    event_count=excluded.event_count,
                    status=excluded.status
            """, (
                incident["incident_id"],
                incident["first_seen"],
                incident["last_seen"],
                json.dumps(list(incident["attack_types"])),
                json.dumps(list(incident["kill_chain_stages"])),
                incident["peak_risk"],
                incident["event_count"],
                incident["status"],
            ))
            conn.commit()

def db_load_recent_events(limit=200):
    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute(
            "SELECT payload_json FROM events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [json.loads(r[0]) for r in reversed(rows)]

# Bootstrap in-memory results from DB on startup
init_db()
results = db_load_recent_events(200)


# ================= SESSION RISK SCORE =================
def update_session_risk(attack_type: str | None, label: str, now: float) -> float:
    """
    Accumulate risk when attacks are detected; decay slowly when benign.
    Returns the new score (0–100).
    """
    alpha = session_risk["ema_alpha"]
    score = session_risk["score"]

    if label == "ATTACK":
        weight = ATTACK_RISK_WEIGHTS.get(attack_type or "Unknown", 35)
        # Boost: new score is EMA-blended toward the attack weight
        score = min(100.0, score + weight * alpha * (1.0 - score / 100.0) * 10)
        session_risk["last_attack_time"] = now
    elif label == "SILENCE":
        score = min(100.0, score + 20 * alpha * (1.0 - score / 100.0) * 5)
    else:
        # Passive decay
        last = session_risk["last_attack_time"]
        if last:
            elapsed = now - last
            decay = session_risk["decay_rate"] * elapsed
            score = max(0.0, score - decay)

    session_risk["score"] = round(float(score), 2)
    return session_risk["score"]


def risk_level(score: float) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


# ================= INCIDENT CHAINING =================
def update_incident(record: dict, now: float) -> str | None:
    """
    Group temporally-close attacks into named incidents.
    Returns the incident_id string if this record belongs to an incident, else None.
    """
    label = record.get("label")
    if label not in ("ATTACK", "SILENCE"):
        # Benign — check if we should close the active incident
        active = incident_state["active"]
        if active and (now - active["last_event_time"]) > INCIDENT_WINDOW_SEC:
            active["status"] = "CLOSED"
            db_upsert_incident(active)
            incident_state["history"].append(dict(active))
            incident_state["active"] = None
        return None

    active = incident_state["active"]
    attack_type = record.get("attack_type") or "Unknown"
    kill_chain = record.get("kill_chain_stage") or "Unknown"
    risk = record.get("session_risk_score", 0)

    if active is None or (now - active["last_event_time"]) > INCIDENT_WINDOW_SEC:
        # Start a new incident
        incident_state["incident_counter"] += 1
        inc_id = f"INC-{incident_state['incident_counter']:04d}"
        active = {
            "incident_id": inc_id,
            "first_seen": record["timestamp"],
            "last_seen": record["timestamp"],
            "last_event_time": now,
            "attack_types": set([attack_type]),
            "kill_chain_stages": set([kill_chain]),
            "kill_chain_progression": [kill_chain],
            "peak_risk": risk,
            "event_count": 1,
            "status": "ACTIVE",
        }
        incident_state["active"] = active
    else:
        # Extend existing incident
        active["last_seen"] = record["timestamp"]
        active["last_event_time"] = now
        active["attack_types"].add(attack_type)
        active["kill_chain_stages"].add(kill_chain)
        # Only append to progression if it's a new/later stage
        if kill_chain not in active["kill_chain_progression"]:
            active["kill_chain_progression"].append(kill_chain)
        active["peak_risk"] = max(active["peak_risk"], risk)
        active["event_count"] += 1

    db_upsert_incident(active)
    return active["incident_id"]


def get_incident_summary(incident: dict) -> dict:
    """Clean JSON-safe summary of an incident for the API/dashboard."""
    stages = incident.get("kill_chain_progression", list(incident.get("kill_chain_stages", [])))
    return {
        "incident_id": incident["incident_id"],
        "status": incident["status"],
        "first_seen": incident["first_seen"],
        "last_seen": incident["last_seen"],
        "attack_types": list(incident["attack_types"]),
        "kill_chain_stages": list(incident["kill_chain_stages"]),
        "kill_chain_progression": stages,
        "peak_risk": incident["peak_risk"],
        "event_count": incident["event_count"],
        "is_multi_stage": len(incident["kill_chain_stages"]) > 1,
    }


# ================= SOC CLASSIFY =================
def soc_classify(features: np.ndarray):
    explanations = []
    mitre_attack = []

    for rule in SOC_RULES:
        hit = True
        observed = {}
        for k, v in rule["conditions"].items():
            obs = float(features[FEATURE_NAMES.index(k)])
            observed[k] = obs
            if obs < v:
                hit = False

        if hit:
            name = rule["name"]
            explanations.append({
                "signal": name,
                "rule": rule["conditions"],
                "observed": observed,
                "why": "All rule conditions met"
            })
            mitre_attack = MITRE_MAP.get(name, [])
            return name, explanations, mitre_attack

    return None, [], []


def compute_threshold():
    if len(results) < 20:
        return 0.6
    scores = [r.get("anomaly_score", 0.0) for r in results[-100:]]
    return float(np.mean(scores) + 2 * np.std(scores))


def confidence_decay(last_time, base=80):
    if not last_time:
        return 0
    elapsed = time.time() - last_time
    return max(25, base - int(elapsed / 10))


# ================= SILENCE DETECTION =================
def is_silence(x: np.ndarray, source: str = "real") -> bool:
    """
    Returns True if traffic matches a silence/evasion signature.
    Passing source="offline" suppresses the check — used when the
    internet is genuinely down so we don't raise false evasion alerts.
    """
    if source == "offline":
        return False
    pps = float(x[FEATURE_NAMES.index("packets_per_second")])
    bps = float(x[FEATURE_NAMES.index("bytes_per_second")])
    sr = float(x[FEATURE_NAMES.index("silence_ratio")])
    return (pps <= SILENCE_PPS_TH and bps <= SILENCE_BPS_TH) or (sr >= SILENCE_RATIO_TH)


# ================= EMA + MAHALANOBIS =================
def extract_baseline_vector(x: np.ndarray) -> np.ndarray:
    return x[BASELINE_IDX].astype(np.float32)


def safe_to_learn(now: float) -> bool:
    last = attack_context["last_attack_time"]
    if not last:
        return True
    return (now - last) > LEARN_COOLDOWN


def mahalanobis_ok(x_vec: np.ndarray) -> bool:
    mu = baseline_context["mean"]
    cov_inv = baseline_context["cov_inv"]
    if mu is None or cov_inv is None:
        return True
    delta = x_vec - mu
    delta_w = delta * WEIGHT_VEC
    dist = float(np.sqrt(delta_w.T @ cov_inv @ delta_w))
    return dist <= MAHAL_THRESHOLD


def mahalanobis_explain(x_vec: np.ndarray):
    mu = baseline_context["mean"]
    cov_inv = baseline_context["cov_inv"]
    if mu is None or cov_inv is None:
        return None, None, None

    delta = x_vec - mu
    delta_w = delta * WEIGHT_VEC
    dist = float(np.sqrt(delta_w.T @ cov_inv @ delta_w))

    scale = baseline_context.get("scale")
    if scale is None:
        diag = np.diag(cov_inv)
        scale = np.where(diag > 0, 1.0 / diag, 1e-3)

    std = np.sqrt(np.maximum(scale, 1e-12))
    z = delta / std
    z_scores = {BASELINE_FEATURES[i]: float(z[i]) for i in range(len(BASELINE_FEATURES))}

    contrib = np.abs(z) * WEIGHT_VEC
    top_idx = np.argsort(-contrib)[:3]
    top = [
        {
            "feature": BASELINE_FEATURES[i],
            "z": float(z[i]),
            "weight": float(WEIGHT_VEC[i]),
            "contribution": float(contrib[i]),
        }
        for i in top_idx
    ]
    return dist, z_scores, top


def mahalanobis_counterfactuals(x_vec: np.ndarray, top_features: list | None = None):
    mu = baseline_context["mean"]
    cov_inv = baseline_context["cov_inv"]
    scale = baseline_context.get("scale")

    if mu is None or cov_inv is None:
        return None

    if scale is None:
        diag = np.diag(cov_inv)
        scale = np.where(diag > 0, 1.0 / diag, 1e-3)

    delta = x_vec - mu
    a = (WEIGHT_VEC ** 2) / np.maximum(scale, 1e-12)
    terms = a * (delta ** 2)
    dist2 = float(np.sum(terms))
    tau2 = float(MAHAL_THRESHOLD ** 2)

    if top_features is None:
        contrib = np.abs(delta) * WEIGHT_VEC / np.sqrt(np.maximum(scale, 1e-12))
        top_idx = np.argsort(-contrib)[:3]
    else:
        name_to_idx = {name: i for i, name in enumerate(BASELINE_FEATURES)}
        top_idx = [name_to_idx[f] for f in top_features if f in name_to_idx][:3]

    cfs = []
    for i in top_idx:
        others = dist2 - terms[i]
        remaining = tau2 - others
        if remaining <= 0:
            std_i = float(np.sqrt(np.maximum(scale[i], 1e-12)))
            bound = MAHAL_THRESHOLD * std_i / float(max(WEIGHT_VEC[i], 1e-6))
        else:
            bound = float(np.sqrt(remaining / float(max(a[i], 1e-12))))

        min_ok = float(mu[i] - bound)
        max_ok = float(mu[i] + bound)
        current = float(x_vec[i])
        closest = current
        if current < min_ok:
            closest = min_ok
        elif current > max_ok:
            closest = max_ok

        cfs.append({
            "feature": BASELINE_FEATURES[i],
            "current": current,
            "baseline_mean": float(mu[i]),
            "suggested_range": [min_ok, max_ok],
            "closest_suggested_value": float(closest),
            "delta_needed": float(closest - current),
        })
    return cfs


def update_shadow_baseline(x_vec: np.ndarray):
    if shadow_baseline["mean"] is None:
        shadow_baseline["mean"] = x_vec
    else:
        shadow_baseline["mean"] = (
            (1 - EMA_ALPHA) * shadow_baseline["mean"] + EMA_ALPHA * x_vec
        )
    shadow_baseline["count"] += 1


def _poison_drift(candidate_mu: np.ndarray) -> float:
    """
    Measures how far the candidate shadow mean has drifted from the active
    baseline, expressed as the maximum per-feature relative change:

        max_i ( |candidate[i] - active[i]| / max(|active[i]|, 1e-6) )

    This is scale-invariant — bytes_per_second and rst_ratio contribute
    equally regardless of their absolute magnitudes.  A value of 1.0 means
    at least one feature has changed by 100% of its baseline value.

    Returns 0.0 if no active baseline exists yet.
    """
    active_mu = baseline_context["mean"]
    if active_mu is None:
        return 0.0
    denom = np.maximum(np.abs(active_mu), 1e-6)
    return float(np.max(np.abs(candidate_mu - active_mu) / denom))


def promote_shadow_baseline():
    if shadow_baseline["count"] < PROMOTION_COUNT:
        return

    candidate_mu = shadow_baseline["mean"]

    # ── POISON GUARD ────────────────────────────────────────────────────────
    # Only run guard once an active baseline exists and has been stable long
    # enough to be trustworthy.
    active_mu = baseline_context["mean"]
    if active_mu is not None and health_state["accepted"] >= POISON_MIN_ACTIVE_SAMPLES:
        drift = _poison_drift(candidate_mu)
        if drift > POISON_DRIFT_THRESHOLD:
            # Block the promotion — shadow is too far from known-good baseline
            poison_guard_state["blocked_promotions"] += 1
            poison_guard_state["last_blocked_at"] = time.time()
            poison_guard_state["last_blocked_drift"] = round(drift, 3)

            print(
                f"[POISON GUARD] ⚠️  Promotion BLOCKED — shadow drift={drift:.3f}σ "
                f"exceeds threshold={POISON_DRIFT_THRESHOLD}σ  "
                f"(total blocks={poison_guard_state['blocked_promotions']})"
            )

            # Reset shadow so it starts re-learning from scratch.
            # We keep the active baseline untouched.
            shadow_baseline["mean"] = None
            shadow_baseline["count"] = 0
            return
    # ── END POISON GUARD ────────────────────────────────────────────────────

    mu = candidate_mu
    scale = np.maximum(np.abs(mu) * 0.1, 1e-3)
    cov = np.diag(scale)
    baseline_context["mean"] = mu
    baseline_context["cov_inv"] = np.linalg.inv(cov)
    baseline_context["scale"] = scale
    baseline_context["last_update"] = time.time()
    shadow_baseline["count"] = 0


def baseline_pps() -> float | None:
    mu = baseline_context["mean"]
    if mu is None:
        return None
    return float(mu[PPS_IN_BASELINE])


def is_low_and_slow(current_pps: float) -> bool:
    bpps = baseline_pps()
    if bpps is None or bpps <= 0:
        return False
    return current_pps < bpps * 0.2


# ================= API =================
@app.post("/predict")
def predict(payload: LogPayload):
    x = np.array(payload.log, dtype=np.float32)
    if x.size != INPUT_DIM:
        return {"error": f"Expected {INPUT_DIM} features"}

    now = time.time()
    pps = float(x[FEATURE_NAMES.index("packets_per_second")])
    silence_flag = is_silence(x, source=payload.source)

    x_vec = extract_baseline_vector(x)
    mahal_distance, z_scores, top_deviating_features = mahalanobis_explain(x_vec)

    top_names = [d.get("feature") for d in top_deviating_features] if isinstance(top_deviating_features, list) else None
    counterfactuals = mahalanobis_counterfactuals(x_vec, top_names) if mahal_distance is not None else None

    explanations = []
    mitre_attack = []

    # ---------- PERSISTENCE / LOW-AND-SLOW ----------
    if (
        attack_context["last_attack_time"]
        and now - attack_context["last_attack_time"] < 300
        and is_low_and_slow(pps)
        and not silence_flag
    ):
        explanations = [{
            "signal": "Persistence (Low-and-Slow)",
            "why": "Traffic dropped below 20% of baseline shortly after an attack (dormant persistence behavior)."
        }]
        mitre_attack = MITRE_MAP.get("Persistence (Low-and-Slow)", [])

        risk = update_session_risk("Persistence (Low-and-Slow)", "ATTACK", now)

        record = {
            "timestamp": datetime.utcnow().isoformat(),
            "label": "ATTACK",
            "attack_type": "Persistence (Low-and-Slow)",
            "kill_chain_stage": "Persistence",
            "confidence": py(confidence_decay(attack_context["last_attack_time"])),
            "anomaly_score": 0.0,
            "mahal_distance": py(mahal_distance) if mahal_distance is not None else None,
            "z_scores": {k: py(v) for k, v in z_scores.items()} if isinstance(z_scores, dict) else None,
            "top_deviating_features": top_deviating_features,
            "counterfactuals": counterfactuals,
            "explanations": explanations,
            "mitre_attack": mitre_attack,
            "session_risk_score": risk,
            "risk_level": risk_level(risk),
            "source": payload.source,
            "incident_id": None,  # filled below
        }
        inc_id = update_incident(record, now)
        record["incident_id"] = inc_id

        # ── SILENCE INTELLIGENCE ──
        bps = float(x[FEATURE_NAMES.index("bytes_per_second")])
        record.update(silence.process(record, source=payload.source, pps=pps, bps=bps))

        # ── GEO IP ENRICHMENT ──
        _src_ip = payload.source if payload.source not in ("simulation", "real") else None
        record = geo_enrich(record, source_ip=_src_ip)

        # ── LLM ENRICHMENT ──
        record = enrich_with_llm(record)

        results.append(record)
        db_insert_event(record)
        msg = build_telegram_message(record)
        if msg:
            send_telegram_alert(msg)
        return record

    # ---------- ML PIPELINE ----------
    data = scaler.transform(x.reshape(1, -1))
    recon = autoencoder.predict(data, verbose=0)
    mse = float(np.mean((data - recon) ** 2))
    threshold = compute_threshold()

    soc_attack, soc_explanations, soc_mitre = soc_classify(x)

    label = "BENIGN"
    attack_type = None
    confidence = 0
    kill_chain_stage = None

    if mse > threshold or soc_attack:
        label = "ATTACK"
        attack_type = soc_attack or "Unknown"

        if attack_type == "Port Scan":
            kill_chain_stage = "Reconnaissance"
        elif attack_type == "DoS":
            kill_chain_stage = "Impact"
        elif attack_type == "Data Exfiltration":
            kill_chain_stage = "Exfiltration"

        probs = classifier.predict(data, verbose=0)[0]
        confidence = max(60, float(np.max(probs) * 100))

        attack_context["last_attack_time"] = now
        attack_context["last_attack_type"] = attack_type

        if soc_attack:
            explanations = soc_explanations
            mitre_attack = soc_mitre
        else:
            explanations = [{
                "signal": "Autoencoder Anomaly",
                "why": "Reconstruction error exceeded dynamic threshold (anomalous behavior).",
                "mse": float(mse),
                "threshold": float(threshold)
            }]
            mitre_attack = []

    # ---------- SILENCE LABEL ----------
    if label == "BENIGN" and silence_flag:
        label = "SILENCE"
        attack_type = "Network Silence"
        kill_chain_stage = None
        confidence = 50
        explanations = [{
            "signal": "Network Silence",
            "why": f"Silence detected: (pps <= {SILENCE_PPS_TH} AND bps <= {SILENCE_BPS_TH}) OR (silence_ratio >= {SILENCE_RATIO_TH})."
        }]
        mitre_attack = MITRE_MAP.get("Network Silence", [])

    # ---------- SESSION RISK ----------
    risk = update_session_risk(attack_type, label, now)

    # ---------- SAFE ONLINE LEARNING ----------
    health_state["seen"] += 1

    accepted_for_learning = (
        label == "BENIGN"
        and not silence_flag
        and safe_to_learn(now)
        and mahalanobis_ok(x_vec)
    )

    health_state["accept_rate_ema"] = (1.0 - HEALTH_BETA) * health_state["accept_rate_ema"] + HEALTH_BETA * (
        1.0 if accepted_for_learning else 0.0
    )

    if accepted_for_learning:
        health_state["accepted"] += 1
        ref_mu = baseline_context["mean"] if baseline_context["mean"] is not None else shadow_baseline["mean"]
        if ref_mu is None:
            drift = 0.0
        else:
            if baseline_context["scale"] is not None:
                ref_sigma = np.sqrt(np.maximum(baseline_context["scale"], 1e-12))
            else:
                ref_sigma = np.sqrt(np.maximum(np.abs(ref_mu) * 0.1, 1e-3))
            drift = float(np.sqrt(np.sum(((x_vec - ref_mu) / ref_sigma) ** 2)))
        health_state["drift_ema"] = (1.0 - HEALTH_BETA) * health_state["drift_ema"] + HEALTH_BETA * drift
        update_shadow_baseline(x_vec)
        promote_shadow_baseline()

    record = {
        "timestamp": datetime.utcnow().isoformat(),
        "label": label,
        "attack_type": attack_type,
        "kill_chain_stage": kill_chain_stage,
        "confidence": py(confidence),
        "anomaly_score": py(mse),
        "mahal_distance": py(mahal_distance) if mahal_distance is not None else None,
        "z_scores": {k: py(v) for k, v in z_scores.items()} if isinstance(z_scores, dict) else None,
        "top_deviating_features": top_deviating_features,
        "counterfactuals": counterfactuals,
        "explanations": explanations if isinstance(explanations, list) else [],
        "mitre_attack": mitre_attack if isinstance(mitre_attack, list) else [],
        "session_risk_score": risk,
        "risk_level": risk_level(risk),
        "source": payload.source,
        "incident_id": None,
    }

    inc_id = update_incident(record, now)
    record["incident_id"] = inc_id

    # ── SILENCE INTELLIGENCE ──
    bps = float(x[FEATURE_NAMES.index("bytes_per_second")])
    record.update(silence.process(record, source=payload.source, pps=pps, bps=bps))

    # ── GEO IP ENRICHMENT ──
    _src_ip = payload.source if payload.source not in ("simulation", "real") else None
    record = geo_enrich(record, source_ip=_src_ip)

    # ── LLM ENRICHMENT ──
    record = enrich_with_llm(record)

    results.append(record)
    db_insert_event(record)

    msg = build_telegram_message(record)
    if msg:
        send_telegram_alert(msg)

    return record


@app.get("/results")
def get_results():
    return [{k: py(v) for k, v in r.items()} for r in results]


# ================= /stats ENDPOINT =================
@app.get("/stats")
def get_stats():
    if not results:
        return {"total_events": 0}

    labels = [r.get("label") for r in results]
    attack_types = [r.get("attack_type") for r in results if r.get("label") == "ATTACK"]
    confidences = [r.get("confidence", 0) for r in results if r.get("label") == "ATTACK"]
    anomaly_scores = [r.get("anomaly_score", 0) for r in results]

    total = len(results)
    total_attacks = labels.count("ATTACK")
    total_benign = labels.count("BENIGN")
    total_silence = labels.count("SILENCE")

    # Attack type breakdown
    type_counts: dict[str, int] = {}
    for t in attack_types:
        if t:
            type_counts[t] = type_counts.get(t, 0) + 1

    # Attack rate per minute (using first/last timestamp)
    attack_rate_per_min = 0.0
    try:
        first_ts = datetime.fromisoformat(results[0]["timestamp"])
        last_ts = datetime.fromisoformat(results[-1]["timestamp"])
        span_min = max((last_ts - first_ts).total_seconds() / 60, 1.0)
        attack_rate_per_min = round(total_attacks / span_min, 3)
    except Exception:
        pass

    # Kill chain stage breakdown
    kc_counts: dict[str, int] = {}
    for r in results:
        kc = r.get("kill_chain_stage")
        if kc:
            kc_counts[kc] = kc_counts.get(kc, 0) + 1

    most_active_kc = max(kc_counts, key=kc_counts.get) if kc_counts else None

    # False positive estimate: ATTACK events where confidence < 70
    low_conf_attacks = sum(1 for r in results if r.get("label") == "ATTACK" and r.get("confidence", 100) < 70)
    fp_rate_est = round(low_conf_attacks / max(total_attacks, 1) * 100, 1)

    # Incident summary
    active_inc = incident_state["active"]
    completed_incs = incident_state["history"]

    current_risk = session_risk["score"]

    return {
        "total_events": total,
        "total_attacks": total_attacks,
        "total_benign": total_benign,
        "total_silence": total_silence,
        "attack_rate_per_minute": attack_rate_per_min,
        "attack_type_breakdown": type_counts,
        "kill_chain_stage_breakdown": kc_counts,
        "most_active_kill_chain_stage": most_active_kc,
        "avg_confidence": round(float(np.mean(confidences)), 2) if confidences else 0,
        "avg_anomaly_score": round(float(np.mean(anomaly_scores)), 6) if anomaly_scores else 0,
        "estimated_fp_rate_pct": fp_rate_est,
        "session_risk_score": current_risk,
        "risk_level": risk_level(current_risk),
        "active_incident": get_incident_summary(active_inc) if active_inc else None,
        "completed_incidents": [get_incident_summary(i) for i in completed_incs[-5:]],
        "total_incidents": incident_state["incident_counter"],
    }


# ================= /incidents ENDPOINT =================
@app.get("/incidents")
def get_incidents():
    active = incident_state["active"]
    history = incident_state["history"]
    all_incidents = ([get_incident_summary(active)] if active else []) + \
                    [get_incident_summary(i) for i in reversed(history)]
    return {
        "total": incident_state["incident_counter"],
        "active": get_incident_summary(active) if active else None,
        "history": [get_incident_summary(i) for i in reversed(history)],
        "all": all_incidents,
    }


def compute_baseline_health() -> dict:
    if baseline_context["mean"] is None:
        return {
            "status": "BOOTSTRAP",
            "score": 0,
            "accept_rate_ema": float(health_state["accept_rate_ema"]),
            "drift_ema": float(health_state["drift_ema"]),
            "sigma_median": None,
            "sigma_min": None,
        }

    scale = baseline_context.get("scale")
    if scale is None:
        sigma_median = None
        sigma_min = None
        var_component = 50.0
    else:
        sigma = np.sqrt(np.maximum(scale, 1e-12))
        sigma_median = float(np.median(sigma))
        sigma_min = float(np.min(sigma))

        if not np.isfinite(sigma_min) or sigma_min < 1e-6:
            return {
                "status": "RED",
                "score": 0,
                "accept_rate_ema": float(health_state["accept_rate_ema"]),
                "drift_ema": float(health_state["drift_ema"]),
                "sigma_median": sigma_median,
                "sigma_min": sigma_min,
            }

        var_component = float(np.clip((np.log10(sigma_median + 1e-12) + 6.0) / 6.0 * 100.0, 0.0, 100.0))

    accept_component = float(np.clip(health_state["accept_rate_ema"] * 100.0, 0.0, 100.0))
    drift_component = float(np.clip(100.0 - (health_state["drift_ema"] / max(MAHAL_THRESHOLD, 1e-6)) * 100.0, 0.0, 100.0))
    score = 0.4 * accept_component + 0.4 * drift_component + 0.2 * var_component

    if score >= 70:
        status = "GREEN"
    elif score >= 40:
        status = "YELLOW"
    else:
        status = "RED"

    return {
        "status": status,
        "score": int(round(score)),
        "accept_rate_ema": float(health_state["accept_rate_ema"]),
        "drift_ema": float(health_state["drift_ema"]),
        "sigma_median": sigma_median,
        "sigma_min": sigma_min,
    }


@app.get("/baseline")
def get_baseline():
    def to_list(v):
        if v is None:
            return None
        return [py(x) for x in np.array(v).tolist()]

    remaining = max(0, PROMOTION_COUNT - shadow_baseline["count"])

    return {
        "baseline_features": BASELINE_FEATURES,
        "baseline_weights": {k: py(v) for k, v in BASELINE_WEIGHTS.items()},
        "baseline_health": compute_baseline_health(),
        "baseline_mean": to_list(baseline_context["mean"]),
        "shadow_mean": to_list(shadow_baseline["mean"]),
        "shadow_count": int(shadow_baseline["count"]),
        "samples_until_promotion": int(remaining),
        "last_update": py(baseline_context["last_update"]),
        "ema_alpha": py(EMA_ALPHA),
        "mahal_threshold": py(MAHAL_THRESHOLD),
        "learn_cooldown_sec": int(LEARN_COOLDOWN),
        "promotion_count": int(PROMOTION_COUNT),
        "poison_guard": {
            "threshold_sigma": POISON_DRIFT_THRESHOLD,
            "blocked_promotions": poison_guard_state["blocked_promotions"],
            "last_blocked_at": py(poison_guard_state["last_blocked_at"]),
            "last_blocked_drift": poison_guard_state["last_blocked_drift"],
        },
    }


# ================= SILENCE ENDPOINTS =================
@app.get("/health")
def get_health():
    """Overall system health — useful for monitoring and demos."""
    return {
        "status": "ok",
        "timestamp": datetime.utcnow().isoformat(),
        "llm": llm_status(),
        "baseline": {
            "active": baseline_context["mean"] is not None,
            "shadow_count": int(shadow_baseline["count"]),
        },
        "events_in_memory": len(results),
        "active_incident": incident_state["active"] is not None,
        "session_risk": session_risk["score"],
    }


@app.get("/silence/map")
def get_silence_map():
    return {
        "hosts":   silence.get_subnet_map(),
        "subnets": silence.get_subnet_summary(),
        "status":  silence.status(),
    }

@app.get("/silence/episodes")
def get_silence_episodes():
    return {
        "active":  silence.get_active_episodes(),
        "summary": silence.get_duration_summary(),
    }

@app.get("/silence/status")
def get_silence_status():
    return silence.status()