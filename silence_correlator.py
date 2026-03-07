"""
logsentinel.silence.correlator
--------------------------------
Correlates silence events with preceding and following attack events
to detect kill-chain patterns that span active → silent → active transitions.

Key patterns detected
---------------------

1. POST-ATTACK SILENCE  (most dangerous)
   Attack detected → then silence.
   Pattern: attacker scanned/exploited, then killed noisy tools to hide.
   Kill chain: Reconnaissance/Impact → Defense Evasion

2. PRE-ATTACK SILENCE  (early warning)
   Extended silence → then attack.
   Pattern: attacker was dormant/patient before striking.
   Kill chain: Defense Evasion → Reconnaissance

3. SANDWICH PATTERN  (advanced persistent threat)
   Attack → Silence → Attack (same or different type)
   Pattern: multi-stage campaign with deliberate pauses.
   Kill chain upgrade: multi-stage, escalate incident severity.

4. SILENCE AFTER EXFILTRATION
   Data Exfiltration → Silence
   Pattern: attacker completed objective, cleaned up, went dark.
   Highest severity — data may already be gone.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

import logging
get_logger = logging.getLogger

log = get_logger(__name__)

# How far back to look for correlated events (seconds)
CORRELATION_WINDOW_SEC = 600   # 10 minutes


@dataclass
class CorrelationEvent:
    label:       str            # ATTACK | SILENCE | BENIGN
    attack_type: Optional[str]
    kill_chain:  Optional[str]
    risk:        float
    ts:          float = field(default_factory=time.time)
    source:      str   = "unknown"


@dataclass
class CorrelationResult:
    pattern:      str            # e.g. "POST_ATTACK_SILENCE"
    severity:     str            # LOW / MEDIUM / HIGH / CRITICAL
    confidence:   float          # 0–100
    description:  str
    mitre_chain:  list[dict]
    preceding:    Optional[CorrelationEvent]
    following:    Optional[CorrelationEvent]
    current:      CorrelationEvent

    def to_dict(self) -> dict:
        return {
            "pattern":     self.pattern,
            "severity":    self.severity,
            "confidence":  round(self.confidence, 1),
            "description": self.description,
            "mitre_chain": self.mitre_chain,
            "preceding_event": {
                "label":       self.preceding.label,
                "attack_type": self.preceding.attack_type,
                "kill_chain":  self.preceding.kill_chain,
                "age_seconds": round(time.time() - self.preceding.ts, 1),
            } if self.preceding else None,
            "detected_at": datetime.now(timezone.utc).isoformat(),
        }


class SilenceCorrelator:
    """
    Sliding-window correlator.

    Feed every detection event in.  When a SILENCE event arrives,
    scan the recent history for attack patterns.  When traffic resumes
    after silence, scan for pre-attack silence patterns.

    Usage
    -----
        correlator = SilenceCorrelator()

        # After each detection:
        results = correlator.ingest(record)
        for r in results:
            print(r.to_dict())
    """

    def __init__(self, window_sec: int = CORRELATION_WINDOW_SEC) -> None:
        self._window = window_sec
        self._history: deque[CorrelationEvent] = deque(maxlen=500)

    def ingest(self, record: dict) -> list[CorrelationResult]:
        """
        Ingest one detection record.
        Returns list of CorrelationResult (may be empty).
        """
        event = CorrelationEvent(
            label       = record.get("label", "BENIGN"),
            attack_type = record.get("attack_type"),
            kill_chain  = record.get("kill_chain_stage"),
            risk        = record.get("session_risk_score", 0),
            source      = record.get("source", "unknown"),
        )

        self._history.append(event)
        self._prune()

        results: list[CorrelationResult] = []

        if event.label == "SILENCE":
            results += self._check_post_attack_silence(event)
            results += self._check_silence_after_exfil(event)

        elif event.label == "ATTACK":
            results += self._check_pre_attack_silence(event)
            results += self._check_sandwich(event)

        for r in results:
            log.warning(
                "🔗 Silence correlation — pattern=%s severity=%s conf=%.0f%%",
                r.pattern, r.severity, r.confidence,
            )

        return results

    # ── PATTERN DETECTORS ────────────────────────────────────────────────

    def _check_post_attack_silence(self, silence: CorrelationEvent) -> list[CorrelationResult]:
        """Attack → Silence within window."""
        preceding = self._last_attack_before(silence.ts)
        if not preceding:
            return []

        age = silence.ts - preceding.ts
        confidence = max(40, 95 - (age / self._window) * 55)

        return [CorrelationResult(
            pattern     = "POST_ATTACK_SILENCE",
            severity    = "HIGH",
            confidence  = confidence,
            description = (
                f"Silence detected {int(age)}s after a {preceding.attack_type} event. "
                f"Attacker likely suppressed noisy tools to evade detection. "
                f"Kill chain: {preceding.kill_chain} → Defense Evasion."
            ),
            mitre_chain = [
                _mitre(preceding.kill_chain, preceding.attack_type),
                {"tactic": "Defense Evasion", "technique": "T1562", "name": "Impair Defenses"},
            ],
            preceding = preceding,
            following = None,
            current   = silence,
        )]

    def _check_silence_after_exfil(self, silence: CorrelationEvent) -> list[CorrelationResult]:
        """Data Exfiltration → Silence. Most critical pattern."""
        preceding = self._last_attack_of_type_before(silence.ts, "Data Exfiltration")
        if not preceding:
            return []

        age = silence.ts - preceding.ts

        return [CorrelationResult(
            pattern     = "POST_EXFIL_SILENCE",
            severity    = "CRITICAL",
            confidence  = 92.0,
            description = (
                f"CRITICAL: Silence detected {int(age)}s after Data Exfiltration. "
                f"Attacker may have completed their objective and gone dark. "
                f"Containment required immediately."
            ),
            mitre_chain = [
                {"tactic": "Exfiltration",    "technique": "TA0010", "name": "Exfiltration (General)"},
                {"tactic": "Defense Evasion", "technique": "T1562",  "name": "Impair Defenses"},
                {"tactic": "Impact",          "technique": "T1485",  "name": "Data Destruction (cleanup)"},
            ],
            preceding = preceding,
            following = None,
            current   = silence,
        )]

    def _check_pre_attack_silence(self, attack: CorrelationEvent) -> list[CorrelationResult]:
        """Silence → Attack. Attacker was patient/dormant."""
        preceding_silence = self._last_silence_before(attack.ts)
        if not preceding_silence:
            return []

        age = attack.ts - preceding_silence.ts
        if age > self._window:
            return []

        confidence = max(35, 80 - (age / self._window) * 45)

        return [CorrelationResult(
            pattern     = "PRE_ATTACK_SILENCE",
            severity    = "HIGH",
            confidence  = confidence,
            description = (
                f"Attack ({attack.attack_type}) occurred {int(age)}s after a silence window. "
                f"Possible APT pattern: attacker was dormant/patient before striking. "
                f"Investigate all activity during the silence gap."
            ),
            mitre_chain = [
                {"tactic": "Defense Evasion", "technique": "T1562", "name": "Impair Defenses"},
                _mitre(attack.kill_chain, attack.attack_type),
            ],
            preceding = preceding_silence,
            following = None,
            current   = attack,
        )]

    def _check_sandwich(self, attack: CorrelationEvent) -> list[CorrelationResult]:
        """Attack → Silence → Attack (sandwich = APT multi-stage)."""
        # Look for: a silence event in the window, with an attack before it
        silence_before = self._last_silence_before(attack.ts)
        if not silence_before:
            return []

        attack_before_silence = self._last_attack_before(silence_before.ts)
        if not attack_before_silence:
            return []

        total_span = attack.ts - attack_before_silence.ts
        if total_span > self._window * 1.5:
            return []

        # Multi-stage: different kill chain stages = higher severity
        stages = {attack_before_silence.kill_chain, attack.kill_chain} - {None}
        is_multi_stage = len(stages) > 1
        severity = "CRITICAL" if is_multi_stage else "HIGH"

        return [CorrelationResult(
            pattern     = "ATTACK_SILENCE_ATTACK",
            severity    = severity,
            confidence  = 88.0 if is_multi_stage else 70.0,
            description = (
                f"Multi-stage pattern: {attack_before_silence.attack_type} → "
                f"silence → {attack.attack_type}. "
                f"{'Multi-stage kill chain detected.' if is_multi_stage else 'Repeated attack with evasion pause.'} "
                f"Total campaign span: {int(total_span)}s."
            ),
            mitre_chain = [
                _mitre(attack_before_silence.kill_chain, attack_before_silence.attack_type),
                {"tactic": "Defense Evasion", "technique": "T1562", "name": "Impair Defenses"},
                _mitre(attack.kill_chain, attack.attack_type),
            ],
            preceding = attack_before_silence,
            following = attack,
            current   = silence_before,
        )]

    # ── HELPERS ──────────────────────────────────────────────────────────

    def _prune(self) -> None:
        cutoff = time.time() - self._window * 2
        while self._history and self._history[0].ts < cutoff:
            self._history.popleft()

    def _last_attack_before(self, ts: float) -> Optional[CorrelationEvent]:
        cutoff = ts - self._window
        for ev in reversed(self._history):
            if ev.ts >= ts:
                continue
            if ev.ts < cutoff:
                break
            if ev.label == "ATTACK":
                return ev
        return None

    def _last_attack_of_type_before(self, ts: float, attack_type: str) -> Optional[CorrelationEvent]:
        cutoff = ts - self._window
        for ev in reversed(self._history):
            if ev.ts >= ts:
                continue
            if ev.ts < cutoff:
                break
            if ev.label == "ATTACK" and ev.attack_type == attack_type:
                return ev
        return None

    def _last_silence_before(self, ts: float) -> Optional[CorrelationEvent]:
        cutoff = ts - self._window
        for ev in reversed(self._history):
            if ev.ts >= ts:
                continue
            if ev.ts < cutoff:
                break
            if ev.label == "SILENCE":
                return ev
        return None


def _mitre(kill_chain: Optional[str], attack_type: Optional[str]) -> dict:
    """Best-effort MITRE entry from kill chain stage or attack type."""
    _map = {
        "Reconnaissance": {"tactic": "Reconnaissance", "technique": "T1046", "name": "Network Service Scanning"},
        "Impact":         {"tactic": "Impact",          "technique": "T1499", "name": "Endpoint Denial of Service"},
        "Exfiltration":   {"tactic": "Exfiltration",    "technique": "TA0010","name": "Exfiltration (General)"},
        "Persistence":    {"tactic": "Persistence",     "technique": "T1053", "name": "Scheduled Task/Job"},
    }
    return _map.get(kill_chain or "", {
        "tactic": kill_chain or "Unknown",
        "technique": "T0000",
        "name": attack_type or "Unknown",
    })
