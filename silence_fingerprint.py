"""
logsentinel.silence.fingerprint
---------------------------------
Learns the *expected* silence pattern for each host / subnet using
a rolling EMA per hour-of-week bucket (7 days × 24 hours = 168 slots).

"Expected silence" means: this host is legitimately quiet at 3 AM on Sunday.
We only alert when silence is *unexpected* given the learned schedule.

Data model
----------
For each source key (IP or subnet CIDR) we maintain:

    bucket[day_of_week][hour_of_day] = {
        "ema_pps"    : float,   # expected packets-per-second
        "ema_bps"    : float,   # expected bytes-per-second
        "ema_active" : float,   # P(window is active) — 0=always silent, 1=always active
        "n"          : int,     # number of observations
    }

A window is "unexpectedly silent" when:
    ema_active > ACTIVE_THRESHOLD  AND  current window is silent
"""

from __future__ import annotations

import json
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import logging
get_logger = logging.getLogger

log = get_logger(__name__)

# ── CONSTANTS ────────────────────────────────────────────────────────────────

EMA_ALPHA        = 0.08   # learning rate per observation
ACTIVE_THRESHOLD = 0.35   # if P(active) > this, silence is unexpected
MIN_OBSERVATIONS = 12     # don't fire until we have enough history


class SilenceFingerprint:
    """
    Per-source EMA silence fingerprinter.

    Thread-safe. Persists state to a JSON file so learned patterns
    survive restarts.

    Usage
    -----
        fp = SilenceFingerprint(persist_path=Path("~/.logsentinel/fingerprints.json"))

        # After each capture window:
        result = fp.observe(
            source="192.168.1.10",
            pps=42.0,
            bps=15000.0,
            is_silent=False,
            ts=datetime.utcnow(),
        )

        if result["unexpected_silence"]:
            # fire alert
    """

    def __init__(
        self,
        persist_path: Optional[Path] = None,
        ema_alpha:    float = EMA_ALPHA,
        active_threshold: float = ACTIVE_THRESHOLD,
        min_obs:      int = MIN_OBSERVATIONS,
    ) -> None:
        self._alpha     = ema_alpha
        self._threshold = active_threshold
        self._min_obs   = min_obs
        self._lock      = threading.Lock()
        self._path      = persist_path

        # structure: { source: { "dow_hod": { ema_pps, ema_bps, ema_active, n } } }
        self._buckets: dict[str, dict[str, dict]] = defaultdict(dict)

        if persist_path and persist_path.exists():
            self._load(persist_path)

    # ── PUBLIC API ───────────────────────────────────────────────────────

    def observe(
        self,
        source:    str,
        pps:       float,
        bps:       float,
        is_silent: bool,
        ts:        Optional[datetime] = None,
    ) -> dict:
        """
        Record one observation window and return an analysis dict.

        Returns
        -------
        {
            "source"             : str,
            "bucket"             : "dow:hod"  e.g. "2:14",
            "n_obs"              : int,
            "ema_active"         : float,
            "expected_active"    : bool,
            "unexpected_silence" : bool,   ← the key signal
            "severity"           : str,    "low"/"medium"/"high"
            "explanation"        : str,
        }
        """
        if ts is None:
            ts = datetime.now(timezone.utc)

        key    = self._bucket_key(ts)
        active = 0.0 if is_silent else 1.0

        with self._lock:
            src_data = self._buckets[source]

            if key not in src_data:
                src_data[key] = {
                    "ema_pps":    pps,
                    "ema_bps":    bps,
                    "ema_active": active,
                    "n":          1,
                }
            else:
                b = src_data[key]
                b["ema_pps"]    = (1 - self._alpha) * b["ema_pps"]    + self._alpha * pps
                b["ema_bps"]    = (1 - self._alpha) * b["ema_bps"]    + self._alpha * bps
                b["ema_active"] = (1 - self._alpha) * b["ema_active"] + self._alpha * active
                b["n"]         += 1

            bucket = src_data[key]
            n           = bucket["n"]
            ema_active  = bucket["ema_active"]
            ema_pps     = bucket["ema_pps"]

        expected_active     = ema_active > self._threshold
        has_enough_history  = n >= self._min_obs
        unexpected_silence  = is_silent and expected_active and has_enough_history

        # Severity: how much do we normally expect traffic right now?
        if unexpected_silence:
            if ema_active > 0.8:
                severity = "high"
            elif ema_active > 0.55:
                severity = "medium"
            else:
                severity = "low"
        else:
            severity = "none"

        explanation = self._explain(
            source, key, is_silent, expected_active,
            ema_active, ema_pps, n, unexpected_silence,
        )

        if unexpected_silence:
            log.warning(
                "🔕 Unexpected silence — source=%s bucket=%s "
                "ema_active=%.2f severity=%s",
                source, key, ema_active, severity,
            )

        self._maybe_persist()

        return {
            "source":              source,
            "bucket":              key,
            "n_obs":               n,
            "ema_active":          round(ema_active, 4),
            "ema_expected_pps":    round(ema_pps, 3),
            "expected_active":     expected_active,
            "unexpected_silence":  unexpected_silence,
            "severity":            severity,
            "explanation":         explanation,
        }

    def get_profile(self, source: str) -> dict:
        """Return the full 168-bucket profile for a source."""
        with self._lock:
            return dict(self._buckets.get(source, {}))

    def all_sources(self) -> list[str]:
        with self._lock:
            return list(self._buckets.keys())

    def silence_heatmap(self) -> dict[str, dict]:
        """
        Return a per-source heatmap of expected-activity probability
        across all 168 hour-of-week buckets.
        Format: { source: { "dow:hod": ema_active, ... } }
        """
        with self._lock:
            return {
                src: {k: round(v["ema_active"], 3) for k, v in buckets.items()}
                for src, buckets in self._buckets.items()
            }

    # ── PRIVATE ──────────────────────────────────────────────────────────

    @staticmethod
    def _bucket_key(ts: datetime) -> str:
        return f"{ts.weekday()}:{ts.hour}"

    def _explain(
        self,
        source: str,
        bucket: str,
        is_silent: bool,
        expected_active: bool,
        ema_active: float,
        ema_pps: float,
        n: int,
        unexpected: bool,
    ) -> str:
        dow_map = ["Mon","Tue","Wed","Thu","Fri","Sat","Sun"]
        try:
            dow, hod = bucket.split(":")
            label = f"{dow_map[int(dow)]} {int(hod):02d}:00"
        except Exception:
            label = bucket

        has_history = (n >= self._min_obs)
        if not has_history:
            return f"Insufficient history for {source} (only {n} observations, need {self._min_obs})."

        if not is_silent:
            return f"{source} is active as expected at {label}."

        if not expected_active:
            return (
                f"{source} is silent at {label}, which matches its learned pattern "
                f"(P(active)={ema_active:.0%})."
            )

        return (
            f"UNEXPECTED: {source} is silent at {label}, but historically "
            f"active {ema_active:.0%} of the time at this hour "
            f"(expected ~{ema_pps:.1f} pps). "
            f"Possible defense evasion, host compromise, or network cut."
        )

    # ── PERSISTENCE ──────────────────────────────────────────────────────

    _persist_counter = 0
    _PERSIST_EVERY   = 50   # write to disk every N observations

    def _maybe_persist(self) -> None:
        if not self._path:
            return
        self._persist_counter += 1
        if self._persist_counter % self._PERSIST_EVERY == 0:
            self._save(self._path)

    def _save(self, path: Path) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with self._lock:
                data = {k: dict(v) for k, v in self._buckets.items()}
            path.write_text(json.dumps(data, indent=2))
        except Exception as exc:
            log.warning("Failed to persist fingerprints: %s", exc)

    def _load(self, path: Path) -> None:
        try:
            data = json.loads(path.read_text())
            with self._lock:
                for src, buckets in data.items():
                    self._buckets[src] = buckets
            log.info("Loaded silence fingerprints for %d sources", len(data))
        except Exception as exc:
            log.warning("Failed to load fingerprints: %s", exc)
