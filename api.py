from fastapi import FastAPI
from pydantic import BaseModel
import numpy as np
from tensorflow.keras.models import load_model
from datetime import datetime
import joblib
import os
import time

# ================= ENV =================
os.environ["TF_ENABLE_ONEDNN_OPTS"] = "0"

app = FastAPI(title="LogSentinel SOC API")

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
# Expanded to include stronger "semantic" scan indicators too.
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
# Bigger weight => feature matters more for the trust gate.
# Smaller weight => feature matters less (easier to spoof / noisier).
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

# ================= MITRE MAP (for dashboard) =================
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
        {"tactic": "Persistence", "technique": "T1053", "name": "Scheduled Task/Job (example)"},
        {"tactic": "Command and Control", "technique": "T1071", "name": "Application Layer Protocol (example)"},
    ],
    "Network Silence": [
        {"tactic": "Defense Evasion", "technique": "T1562", "name": "Impair Defenses (conceptual)"},
    ],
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
    "mean": None,       # vector mean (EMA)
    "cov_inv": None,    # inverse covariance for Mahalanobis gating
    "scale": None,      # diagonal variances used to build cov_inv (for explainability)
    "last_update": None
}

# ---------- QUARANTINED BASELINE ----------
shadow_baseline = {
    "mean": None,       # shadow vector mean (EMA)
    "count": 0
}

# ---------- BASELINE HEALTH (meta-monitoring) ----------
# Tracks whether the baseline is stable/reliable (for SOC meta-monitoring).
health_state = {
    "seen": 0,
    "accepted": 0,
    "accept_rate_ema": 0.0,   # EMA of accept decisions (1=accepted,0=blocked)
    "drift_ema": 0.0,         # EMA of normalized drift when accepted
}
HEALTH_BETA = 0.05  # smoothing for health metrics

# ================= LEARNING PARAMS =================
EMA_ALPHA = 0.05
PROMOTION_COUNT = 50
LEARN_COOLDOWN = 600          # seconds after attack where learning is frozen
MAHAL_THRESHOLD = 3.0         # trust gate

# ================= SILENCE PARAMS =================
SILENCE_PPS_TH = 1.0          # below this = very low traffic
SILENCE_BPS_TH = 200.0        # bytes/sec threshold for silence
SILENCE_RATIO_TH = 0.8        # if you feed a meaningful silence_ratio feature

# ================= UTILS =================
def py(v):
    """Convert NumPy scalars to native Python types (JSON-safe)."""
    if isinstance(v, (np.float32, np.float64)):
        return float(v)
    if isinstance(v, (np.int32, np.int64)):
        return int(v)
    return v


def soc_classify(features: np.ndarray):
    """
    Returns:
      soc_attack_name (str|None),
      explanations (list),
      mitre_attack (list)
    """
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
def is_silence(x: np.ndarray) -> bool:
    """
    Silence-aware blocking:
    If traffic is essentially inactive, we DO NOT allow it to update baselines.
    """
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
    """
    Feature-weighted Mahalanobis gate:
    distance computed in weighted feature space to emphasize security-relevant signals.
    """
    mu = baseline_context["mean"]
    cov_inv = baseline_context["cov_inv"]

    if mu is None or cov_inv is None:
        return True  # allow early bootstrapping into quarantine

    delta = x_vec - mu

    # Apply feature weights (volume knobs) before measuring distance
    delta_w = delta * WEIGHT_VEC

    # With diagonal-ish cov_inv this is fast; still works for any SPD cov_inv.
    dist = float(np.sqrt(delta_w.T @ cov_inv @ delta_w))
    return dist <= MAHAL_THRESHOLD


def mahalanobis_explain(x_vec: np.ndarray):
    """
    Explainable Mahalanobis details (used for dashboards / judges).

    Returns:
        dist (float|None): feature-weighted Mahalanobis distance to current baseline.
        z_scores (dict|None): per-feature normalized deviation (delta / std).
        top (list|None): top 3 deviating baseline features ranked by |z| * weight.
    """
    mu = baseline_context["mean"]
    cov_inv = baseline_context["cov_inv"]

    if mu is None or cov_inv is None:
        return None, None, None

    delta = x_vec - mu

    # ---- distance (same as the trust gate) ----
    delta_w = delta * WEIGHT_VEC
    dist = float(np.sqrt(delta_w.T @ cov_inv @ delta_w))

    # ---- z-scores (human-friendly) ----
    scale = baseline_context.get("scale")
    if scale is None:
        # Fallback: if cov_inv is diagonal, scale = 1/diag(cov_inv)
        diag = np.diag(cov_inv)
        scale = np.where(diag > 0, 1.0 / diag, 1e-3)

    std = np.sqrt(np.maximum(scale, 1e-12))
    z = delta / std

    z_scores = {BASELINE_FEATURES[i]: float(z[i]) for i in range(len(BASELINE_FEATURES))}

    # rank by contribution used in the gate: |z| * weight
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
    """
    Counterfactuals: for an out-of-bound sample, suggest the *minimal* per-feature change
    required to bring the weighted Mahalanobis distance under the gate threshold, assuming
    other features stay the same.

    This is NOT retraining. It's pure math over the current baseline (mu, scale, weights).
    """
    mu = baseline_context["mean"]
    cov_inv = baseline_context["cov_inv"]
    scale = baseline_context.get("scale")

    if mu is None or cov_inv is None:
        return None

    # We expect diagonal cov_inv (built from diag(scale)), but handle any matrix by using its diagonal as approximation.
    if scale is None:
        diag = np.diag(cov_inv)
        scale = np.where(diag > 0, 1.0 / diag, 1e-3)

    # distance^2 = sum_i (w_i * delta_i)^2 / scale_i   (since cov_inv = diag(1/scale))
    delta = x_vec - mu
    a = (WEIGHT_VEC ** 2) / np.maximum(scale, 1e-12)  # coefficients per feature
    terms = a * (delta ** 2)
    dist2 = float(np.sum(terms))
    tau2 = float(MAHAL_THRESHOLD ** 2)

    # Choose which features to generate counterfactuals for: default to the top 3 contributors.
    if top_features is None:
        contrib = np.abs(delta) * WEIGHT_VEC / np.sqrt(np.maximum(scale, 1e-12))
        top_idx = np.argsort(-contrib)[:3]
    else:
        name_to_idx = {name: i for i, name in enumerate(BASELINE_FEATURES)}
        top_idx = [name_to_idx[f] for f in top_features if f in name_to_idx][:3]

    cfs = []
    for i in top_idx:
        # If already within gate and this feature isn't pushing it, you can still show the safe range.
        others = dist2 - terms[i]
        remaining = tau2 - others  # budget left for this feature
        if remaining <= 0:
            # Other features alone exceed the threshold; changing only this feature can't fix it.
            # Provide per-feature +/-3sigma band as a reasonable "safe band".
            std_i = float(np.sqrt(np.maximum(scale[i], 1e-12)))
            bound = MAHAL_THRESHOLD * std_i / float(max(WEIGHT_VEC[i], 1e-6))
        else:
            bound = float(np.sqrt(remaining / float(max(a[i], 1e-12))))

        min_ok = float(mu[i] - bound)
        max_ok = float(mu[i] + bound)
        current = float(x_vec[i])

        # Minimal change: clamp current to [min_ok, max_ok]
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
    """Vector EMA update in quarantine."""
    if shadow_baseline["mean"] is None:
        shadow_baseline["mean"] = x_vec
    else:
        shadow_baseline["mean"] = (
            (1 - EMA_ALPHA) * shadow_baseline["mean"] + EMA_ALPHA * x_vec
        )
    shadow_baseline["count"] += 1


def promote_shadow_baseline():
    """
    Promote only after enough trusted benign samples (quarantine).

    NOTE: We keep a robust diagonal covariance for speed.
    Feature weights are applied in the gate (mahalanobis_ok), not here.
    """
    if shadow_baseline["count"] >= PROMOTION_COUNT:
        mu = shadow_baseline["mean"]

        # Robust diagonal covariance scale (avoid negatives / zeros)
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
    """
    Persistence check based on learned baseline pps:
    if pps drops below 20% of normal shortly after an attack => suspicious persistence.
    """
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
    silence_flag = is_silence(x)

    # Baseline vector + explainability (does not affect decisions)
    x_vec = extract_baseline_vector(x)
    mahal_distance, z_scores, top_deviating_features = mahalanobis_explain(x_vec)

    # Counterfactuals: minimal changes to fall back inside the Mahalanobis trust region
    top_names = [d.get("feature") for d in top_deviating_features] if isinstance(top_deviating_features, list) else None
    counterfactuals = mahalanobis_counterfactuals(x_vec, top_names) if mahal_distance is not None else None

    # Default fields for dashboard panels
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
            "source": payload.source
        }
        results.append(record)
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

        # Explanations / MITRE for dashboard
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

    # ---------- SILENCE LABEL (useful for dashboard) ----------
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

    # ---------- SAFE ONLINE LEARNING (SILENCE-AWARE BLOCKING) ----------
    # Health meta-monitoring counts every sample; "accepted" means it was trusted for learning.
    health_state["seen"] += 1

    accepted_for_learning = (
        label == "BENIGN"
        and not silence_flag
        and safe_to_learn(now)
        and mahalanobis_ok(x_vec)
    )

    # Update acceptance-rate EMA (1 if accepted, else 0)
    health_state["accept_rate_ema"] = (1.0 - HEALTH_BETA) * health_state["accept_rate_ema"] + HEALTH_BETA * (
        1.0 if accepted_for_learning else 0.0
    )

    if accepted_for_learning:
        health_state["accepted"] += 1

        # Measure normalized drift relative to the current reference mean
        ref_mu = baseline_context["mean"] if baseline_context["mean"] is not None else shadow_baseline["mean"]
        if ref_mu is None:
            drift = 0.0
        else:
            # Use a robust per-feature scale: baseline sigma if available, else proxy from ref_mu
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
        "source": payload.source
    }

    results.append(record)
    return record


@app.get("/results")
def get_results():
    return [{k: py(v) for k, v in r.items()} for r in results]


def compute_baseline_health() -> dict:
    """Return health score/status based on acceptance rate, drift, and variance scale."""
    # If not promoted, health is bootstrapping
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

        # Very tiny sigma means z-scores explode -> unreliable baseline scale
        if not np.isfinite(sigma_min) or sigma_min < 1e-6:
            return {
                "status": "RED",
                "score": 0,
                "accept_rate_ema": float(health_state["accept_rate_ema"]),
                "drift_ema": float(health_state["drift_ema"]),
                "sigma_median": sigma_median,
                "sigma_min": sigma_min,
            }

        # Map sigma_median to [0,100] using log scale (demo-friendly, unit-agnostic)
        # sigma_median ~1e-6 => 0, ~1 => ~100
        var_component = float(np.clip((np.log10(sigma_median + 1e-12) + 6.0) / 6.0 * 100.0, 0.0, 100.0))

    accept_component = float(np.clip(health_state["accept_rate_ema"] * 100.0, 0.0, 100.0))

    # Drift is measured in "normalized units"; scale it relative to MAHAL_THRESHOLD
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
    }
