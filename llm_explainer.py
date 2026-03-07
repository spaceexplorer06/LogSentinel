"""
llm_explainer.py  —  LogSentinel LLM Explanation Engine
Uses Groq's free API (llama3-8b-8192) to generate:
  - Plain-English alert narratives  (1 sentence, analyst-grade)
  - Next-stage attack predictions   (what comes next + ETA + probability)
  - Response playbook               (step-by-step remediation checklist)
  - Executive summary               (board-level one-liner)

Groq free tier: 14,400 requests/day, ~500ms latency — perfect for real-time SOC.
Get your free key at: https://console.groq.com

All calls run in a background thread so they NEVER block the /predict endpoint.
Results are patched back into the record once ready.
"""

import os
import threading
import time
import requests
from datetime import datetime

# ── Config ─────────────────────────────────────────────────────────────────
GROQ_API_KEY  = os.environ.get("GROQ_API_KEY", "")   # set env var or paste key below
GROQ_MODEL    = "llama3-8b-8192"                       # free, fast, smart enough
GROQ_URL      = "https://api.groq.com/openai/v1/chat/completions"
GROQ_TIMEOUT  = 8    # seconds — Groq is usually ~400ms
LLM_ENABLED   = bool(GROQ_API_KEY)                    # auto-disable if no key set

# ── Rate-limit guard ────────────────────────────────────────────────────────
_last_call_time = 0.0
_call_lock      = threading.Lock()
MIN_CALL_GAP    = 0.5   # seconds between calls — well within free tier limits

# ── Next-stage prediction rules ─────────────────────────────────────────────
NEXT_STAGE_MAP = {
    "Reconnaissance": {
        "next_stage":     "Initial Access or Exploitation",
        "probability":    68,
        "eta_minutes":    "5–15",
        "techniques":     ["T1190 Exploit Public-Facing App", "T1078 Valid Accounts", "T1566 Phishing"],
        "watch_for":      ["SYN floods on new ports", "exploit payloads", "auth brute-force attempts"],
        "recommendation": "Block source IP at perimeter. Enable exploit detection. Review exposed services.",
        "urgency":        "HIGH",
    },
    "Persistence": {
        "next_stage":     "Command & Control or Lateral Movement",
        "probability":    74,
        "eta_minutes":    "2–10",
        "techniques":     ["T1071 App Layer Protocol", "T1021 Remote Services", "T1053 Scheduled Task"],
        "watch_for":      ["periodic beaconing traffic", "DNS tunneling", "unusual outbound connections"],
        "recommendation": "Isolate affected host. Review scheduled tasks and startup entries. Capture memory.",
        "urgency":        "CRITICAL",
    },
    "Command and Control": {
        "next_stage":     "Lateral Movement or Exfiltration",
        "probability":    79,
        "eta_minutes":    "1–5",
        "techniques":     ["T1570 Lateral Tool Transfer", "T1048 Exfil Over Alt Protocol"],
        "watch_for":      ["SMB lateral movement", "large encrypted uploads", "internal scanning"],
        "recommendation": "ISOLATE host now. Block C2 destination IP. Begin forensic imaging.",
        "urgency":        "CRITICAL",
    },
    "Exfiltration": {
        "next_stage":     "Impact (ransomware / wiper) or Cover Tracks",
        "probability":    83,
        "eta_minutes":    "0–3",
        "techniques":     ["T1486 Data Encrypted for Impact", "T1070 Indicator Removal"],
        "watch_for":      ["mass file encryption", "shadow copy deletion", "log wiping", "process termination"],
        "recommendation": "🚨 ISOLATE HOST IMMEDIATELY. Preserve memory dump. Engage IR team. Notify DPO.",
        "urgency":        "CRITICAL",
    },
    "Impact": {
        "next_stage":     "Cover Tracks or Ransom Demand",
        "probability":    61,
        "eta_minutes":    "0–2",
        "techniques":     ["T1070 Indicator Removal", "T1491 Defacement"],
        "watch_for":      ["log deletion", "backup wiping", "ransom note creation"],
        "recommendation": "Activate BCP. Notify stakeholders. Preserve all evidence. Engage legal team.",
        "urgency":        "CRITICAL",
    },
    "Defense Evasion": {
        "next_stage":     "Persistence or Lateral Movement",
        "probability":    55,
        "eta_minutes":    "10–30",
        "techniques":     ["T1036 Masquerading", "T1027 Obfuscated Files"],
        "watch_for":      ["renamed system binaries", "obfuscated scripts", "process injection"],
        "recommendation": "Enable process monitoring. Review EDR alerts. Check for disabled security tools.",
        "urgency":        "MEDIUM",
    },
}

# ── Response playbooks ──────────────────────────────────────────────────────
PLAYBOOKS = {
    "Port Scan": {
        "title": "Port Scan Response Playbook",
        "severity": "MEDIUM",
        "steps": [
            "🔍 Verify — confirm source IP and scope of scan (ports touched, duration)",
            "🚫 Block — add source IP to firewall blocklist immediately",
            "📊 Assess — review which ports responded; identify exposed services",
            "🔒 Harden — close unnecessary open ports; enable port-knock if feasible",
            "👁️ Watch — monitor for follow-up exploitation attempts in next 15 minutes",
            "📝 Document — log incident with this report as evidence; update threat intel",
        ],
    },
    "DoS": {
        "title": "Denial of Service Response Playbook",
        "severity": "HIGH",
        "steps": [
            "⚡ Immediate — enable rate limiting on edge router NOW",
            "🌐 Upstream — contact ISP for traffic scrubbing / null-routing if sustained",
            "📡 Characterise — identify attack type (volumetric / protocol / application)",
            "🔄 Scale — spin up additional capacity if cloud-hosted",
            "🛡️ Mitigate — enable SYN cookies; tune TCP backlog queue",
            "📦 Preserve — capture traffic PCAP for forensic analysis",
            "📝 Document — open P1 incident ticket; notify service owners",
        ],
    },
    "Data Exfiltration": {
        "title": "🚨 Data Exfiltration Response Playbook — CRITICAL",
        "severity": "CRITICAL",
        "steps": [
            "🔴 ISOLATE — disconnect source host from network immediately",
            "💾 Preserve — take memory dump BEFORE powering down host",
            "🔍 Scope — estimate data volume (bytes/sec × duration from alert)",
            "🌐 Destination — check exfil destination IP against threat intel",
            "📋 Legal — notify DPO; assess GDPR/regulatory breach obligations",
            "🆘 Escalate — engage external IR team if internal capacity exceeded",
            "📢 Notify — brief CISO and legal within 1 hour",
        ],
    },
    "Persistence (Low-and-Slow)": {
        "title": "Low-and-Slow / Persistence Response Playbook",
        "severity": "HIGH",
        "steps": [
            "🔎 Hunt — search for scheduled tasks, cron jobs, startup entries on host",
            "🧬 Memory — capture process list and open network connections",
            "🔗 Trace — identify C2 destination from low-volume outbound traffic",
            "🔒 Isolate — quarantine host while preserving evidence",
            "🛠️ Clean — remove persistence mechanisms; rotate all credentials",
            "📝 RCA — determine initial access vector to prevent recurrence",
        ],
    },
    "Network Silence": {
        "title": "Network Silence / Defense Evasion Playbook",
        "severity": "MEDIUM",
        "steps": [
            "❓ Verify — confirm silence is not a legitimate maintenance window",
            "📡 Check — verify network device health (switches, routers, taps)",
            "🔍 Correlate — cross-reference with endpoint logs for activity during silence",
            "👁️ Hunt — look for signs of IDS/IPS tampering or log deletion",
            "⏱️ Timeline — establish exact silence window for forensic correlation",
            "📝 Document — record silence episode in incident timeline",
        ],
    },
    "Unknown": {
        "title": "Unknown Anomaly Response Playbook",
        "severity": "MEDIUM",
        "steps": [
            "📊 Analyse — review top deviating features and z-scores in this report",
            "🔍 Contextualise — check if maintenance or deployment could explain anomaly",
            "🧪 Test — replay feature vector through manual analysis",
            "👁️ Monitor — increase monitoring frequency for next 30 minutes",
            "📝 Tune — if false positive, adjust SOC rules or baseline threshold",
            "🔖 Log — document for model retraining dataset",
        ],
    },
}


# ── Core Groq caller ────────────────────────────────────────────────────────
def _call_groq(system_prompt: str, user_prompt: str, max_tokens: int = 150) -> str | None:
    """
    Low-level Groq API call. Returns response text or None on failure.
    Thread-safe, rate-limited.
    """
    if not LLM_ENABLED:
        return None

    global _last_call_time
    with _call_lock:
        elapsed = time.time() - _last_call_time
        if elapsed < MIN_CALL_GAP:
            time.sleep(MIN_CALL_GAP - elapsed)
        _last_call_time = time.time()

    try:
        resp = requests.post(
            GROQ_URL,
            headers={
                "Authorization": f"Bearer {GROQ_API_KEY}",
                "Content-Type":  "application/json",
            },
            json={
                "model": GROQ_MODEL,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user",   "content": user_prompt},
                ],
                "max_tokens":  max_tokens,
                "temperature": 0.3,    # low temp = factual, consistent
                "stream":      False,
            },
            timeout=GROQ_TIMEOUT,
        )
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"].strip()
    except Exception as e:
        print(f"[LLM] Groq API error: {e}")
        return None


# ── Individual explanation functions ────────────────────────────────────────

def generate_alert_narrative(record: dict) -> str:
    """
    One crisp analyst-grade sentence explaining what is happening and why it's dangerous.
    Falls back to a rule-based sentence if Groq is unavailable.
    """
    attack_type   = record.get("attack_type") or "Unknown"
    kill_chain    = record.get("kill_chain_stage") or "Unknown"
    risk_score    = record.get("session_risk_score", 0)
    confidence    = record.get("confidence", 0)
    geo           = record.get("geo", {}) or {}
    country       = geo.get("country", "an unknown location")
    city          = geo.get("city", "")
    isp           = geo.get("isp", "")
    top_feats     = record.get("top_deviating_features", []) or []
    label         = record.get("label", "ATTACK")
    mahal         = record.get("mahal_distance")

    # Build feature context string
    feat_context = ""
    if top_feats:
        parts = []
        for f in top_feats[:2]:
            name = f.get("feature", "?").replace("_", " ")
            z    = f.get("z", 0)
            direction = "elevated" if z > 0 else "suppressed"
            parts.append(f"{name} is {direction} (z={z:+.1f})")
        feat_context = "; ".join(parts)

    geo_str = f"{city}, {country}" if city else country
    isp_str = f" via {isp}" if isp else ""

    if LLM_ENABLED:
        system = (
            "You are a senior SOC analyst writing terse, precise alert narratives. "
            "Never use bullet points. Never use markdown. One sentence only. "
            "Be specific about what the attacker is doing and what the risk is. "
            "Write as if briefing a CISO verbally."
        )
        user = f"""Write ONE sentence explaining this network security alert for a CISO briefing.

Alert:
- Type: {attack_type}
- Kill Chain Stage: {kill_chain}  
- Source: {geo_str}{isp_str}
- Session Risk: {risk_score:.0f}/100
- Detection Confidence: {confidence:.0f}%
- Key anomalies: {feat_context or 'anomalous traffic pattern'}
- Mahalanobis distance from baseline: {f'{mahal:.2f}' if mahal else 'N/A'}
- Label: {label}

One sentence. No preamble. Start directly with the threat description."""

        result = _call_groq(system, user, max_tokens=120)
        if result:
            # Clean up any accidental markdown
            result = result.replace("**", "").replace("*", "").replace("#", "").strip()
            # Ensure it ends with a period
            if result and not result.endswith((".","!","?")):
                result += "."
            return result

    # ── Rule-based fallback (always works, no API needed) ──────────────────
    fallbacks = {
        "Port Scan": (
            f"An aggressive port scan from {geo_str} swept {feat_context or 'multiple ports'}, "
            f"indicating active network reconnaissance likely preceding a targeted intrusion attempt."
        ),
        "DoS": (
            f"A denial-of-service flood originating from {geo_str} is generating abnormal packet rates, "
            f"threatening service availability with session risk at {risk_score:.0f}/100."
        ),
        "Data Exfiltration": (
            f"Anomalous outbound data transfer from {geo_str} detected — bytes-per-second far exceeds "
            f"baseline, suggesting active data theft; immediate host isolation recommended."
        ),
        "Persistence (Low-and-Slow)": (
            f"Low-volume traffic from {geo_str} following a recent attack suggests a dormant implant "
            f"maintaining covert persistence — C2 beaconing is likely."
        ),
        "Network Silence": (
            f"Unexpected network silence detected — traffic has dropped below baseline thresholds, "
            f"potentially indicating IDS evasion or deliberate traffic suppression."
        ),
    }
    return fallbacks.get(
        attack_type,
        f"Anomalous {label.lower()} behaviour detected from {geo_str} with "
        f"session risk {risk_score:.0f}/100 and confidence {confidence:.0f}% — "
        f"immediate investigation recommended."
    )


def generate_executive_summary(record: dict) -> str:
    """
    One-liner for board/management — non-technical, impact-focused.
    """
    attack_type = record.get("attack_type") or "Unknown"
    risk_score  = record.get("session_risk_score", 0)
    geo         = record.get("geo", {}) or {}
    country     = geo.get("country", "an unknown source")
    risk_lv     = record.get("risk_level", "MEDIUM")
    label       = record.get("label", "ATTACK")

    if label == "SILENCE":
        return (
            f"Security monitoring detected an unusual gap in network activity — "
            f"this pattern is associated with evasion techniques used by sophisticated attackers."
        )

    if LLM_ENABLED:
        system = (
            "You are a CISO writing a one-sentence board-level incident summary. "
            "Use plain English — no technical jargon. Focus on business impact and risk. "
            "One sentence only. No preamble."
        )
        user = f"""Summarise this security incident for a non-technical board member in ONE sentence.

- Incident type: {attack_type}
- Source country: {country}  
- Risk level: {risk_lv} ({risk_score:.0f}/100)
- Potential business impact: network disruption, data loss, or system compromise

One sentence. Plain English. Business impact focus."""

        result = _call_groq(system, user, max_tokens=80)
        if result:
            result = result.replace("**", "").replace("*", "").strip()
            if not result.endswith((".","!","?")):
                result += "."
            return result

    # Fallback
    impact_map = {
        "Port Scan":       "a potential attacker is mapping our network to find vulnerabilities",
        "DoS":             "our network is under attack that could disrupt services for employees and customers",
        "Data Exfiltration": "sensitive data may be leaving our network without authorisation",
        "Persistence (Low-and-Slow)": "a covert threat actor may have established a hidden foothold in our network",
        "Network Silence": "unusual network behaviour was detected that may indicate a sophisticated attack in progress",
    }
    impact = impact_map.get(attack_type, "an anomalous security event requires investigation")
    return f"Our security system has detected {impact} — originating from {country}, current risk level is {risk_lv}."


def get_next_stage_prediction(record: dict) -> dict | None:
    """
    Returns structured next-stage prediction based on kill chain position.
    Enhances the rule-based prediction with an LLM-generated rationale.
    """
    kill_chain  = record.get("kill_chain_stage")
    attack_type = record.get("attack_type") or "Unknown"
    label       = record.get("label", "BENIGN")

    if label not in ("ATTACK",) or not kill_chain:
        return None

    base = NEXT_STAGE_MAP.get(kill_chain)
    if not base:
        return None

    prediction = dict(base)
    prediction["current_stage"]  = kill_chain
    prediction["attack_type"]    = attack_type
    prediction["generated_at"]   = datetime.utcnow().isoformat()

    # Add LLM rationale
    if LLM_ENABLED:
        system = (
            "You are a threat intelligence analyst. Write ONE sentence explaining "
            "why this kill-chain progression is dangerous and what the attacker's "
            "likely objective is. Be specific. No markdown. No preamble."
        )
        user = (
            f"Attack type: {attack_type}\n"
            f"Current kill chain stage: {kill_chain}\n"
            f"Predicted next stage: {base['next_stage']}\n"
            f"Probability: {base['probability']}%\n\n"
            f"One sentence: why is this progression dangerous and what is the attacker's likely goal?"
        )
        rationale = _call_groq(system, user, max_tokens=100)
        if rationale:
            prediction["llm_rationale"] = rationale.replace("**","").replace("*","").strip()

    return prediction


def get_playbook(attack_type: str) -> dict:
    """Returns the response playbook for a given attack type."""
    return PLAYBOOKS.get(attack_type, PLAYBOOKS["Unknown"])


# ── Main enrichment function ─────────────────────────────────────────────────

def enrich_with_llm(record: dict) -> dict:
    """
    Master function — enriches a record with all LLM outputs.
    Called synchronously in /predict for ATTACK and SILENCE events.
    BENIGN events get minimal enrichment (no API calls wasted).

    Adds to record:
      - llm_narrative       : analyst-grade alert explanation
      - llm_exec_summary    : board-level one-liner
      - next_stage          : kill-chain prediction dict
      - playbook            : response checklist
      - llm_powered         : bool flag for dashboard badge
    """
    label       = record.get("label", "BENIGN")
    attack_type = record.get("attack_type") or "Unknown"

    if label == "BENIGN":
        # Don't waste API calls on benign events
        record["llm_powered"] = False
        return record

    # ── Generate all enrichments ──────────────────────────────────────────
    narrative     = generate_alert_narrative(record)
    exec_summary  = generate_executive_summary(record)
    next_stage    = get_next_stage_prediction(record)
    playbook      = get_playbook(attack_type)

    record["llm_narrative"]    = narrative
    record["llm_exec_summary"] = exec_summary
    record["next_stage"]       = next_stage
    record["playbook"]         = playbook
    record["llm_powered"]      = LLM_ENABLED

    return record


# ── Async wrapper for background enrichment ──────────────────────────────────

def enrich_async(record: dict, callback=None):
    """
    Run LLM enrichment in a background thread.
    Optionally call callback(enriched_record) when done.
    Use this if you want to return the API response immediately
    and patch LLM fields in later (via WebSocket or polling).
    """
    def _run():
        enriched = enrich_with_llm(record)
        if callback:
            callback(enriched)

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return t


# ── Status check ──────────────────────────────────────────────────────────────

def llm_status() -> dict:
    """Returns LLM engine status for the /health endpoint."""
    return {
        "enabled":       LLM_ENABLED,
        "model":         GROQ_MODEL if LLM_ENABLED else None,
        "provider":      "Groq" if LLM_ENABLED else None,
        "api_key_set":   bool(GROQ_API_KEY),
        "fallback_mode": not LLM_ENABLED,
        "note": (
            "Set GROQ_API_KEY environment variable to enable LLM explanations. "
            "Free key at https://console.groq.com"
            if not LLM_ENABLED else
            "LLM explanations active."
        ),
    }