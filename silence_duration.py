"""
logsentinel.silence.duration_tracker
--------------------------------------
Tracks continuous silence duration per source.

"How long has host X been silent?"

A silence *episode* starts when a source transitions from active → silent.
It ends when we see traffic again, or when it's force-closed.

Generates escalating severity alerts:
    >  2 min  → LOW
    >  5 min  → MEDIUM
    > 15 min  → HIGH
    > 45 min  → CRITICAL
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

import logging
get_logger = logging.getLogger

log = get_logger(__name__)

# Escalation thresholds (seconds)
SEVERITY_THRESHOLDS = [
    (45 * 60, "CRITICAL"),
    (15 * 60, "HIGH"),
    ( 5 * 60, "MEDIUM"),
    ( 2 * 60, "LOW"),
]


@dataclass
class SilenceEpisode:
    source:       str
    started_at:   float          # epoch seconds
    last_seen:    float          # epoch seconds (updated each silent window)
    ended_at:     Optional[float] = None
    peak_severity: str           = "LOW"
    alert_levels_fired: set      = field(default_factory=set)

    @property
    def duration_seconds(self) -> float:
        end = self.ended_at or time.time()
        return end - self.started_at

    @property
    def is_active(self) -> bool:
        return self.ended_at is None

    def current_severity(self) -> str:
        d = self.duration_seconds
        for threshold, level in SEVERITY_THRESHOLDS:
            if d >= threshold:
                return level
        return "NONE"

    def to_dict(self) -> dict:
        return {
            "source":          self.source,
            "started_at":      datetime.fromtimestamp(self.started_at, tz=timezone.utc).isoformat(),
            "duration_seconds": round(self.duration_seconds, 1),
            "duration_human":  _human(self.duration_seconds),
            "severity":        self.current_severity(),
            "is_active":       self.is_active,
            "ended_at": (
                datetime.fromtimestamp(self.ended_at, tz=timezone.utc).isoformat()
                if self.ended_at else None
            ),
        }


class SilenceDurationTracker:
    """
    Maintains active silence episodes per source.

    Usage
    -----
        tracker = SilenceDurationTracker()

        # call every capture window:
        alerts = tracker.update(source="192.168.1.10", is_silent=True)
        for alert in alerts:
            print(alert)   # {"source": ..., "severity": "HIGH", "duration_human": "17m 3s", ...}
    """

    def __init__(self) -> None:
        self._lock    = threading.Lock()
        self._active: dict[str, SilenceEpisode] = {}   # source → active episode
        self._history: list[SilenceEpisode]      = []  # completed episodes

    def update(self, source: str, is_silent: bool) -> list[dict]:
        """
        Record one capture window for a source.

        Returns a list of alert dicts (may be empty) for any new
        severity-level crossings that occurred.
        """
        now    = time.time()
        alerts = []

        with self._lock:
            episode = self._active.get(source)

            if is_silent:
                if episode is None:
                    # New silence episode
                    episode = SilenceEpisode(
                        source=source,
                        started_at=now,
                        last_seen=now,
                    )
                    self._active[source] = episode
                    log.debug("Silence episode started for %s", source)
                else:
                    episode.last_seen = now

                # Check for new severity escalation
                severity = episode.current_severity()
                if severity != "NONE" and severity not in episode.alert_levels_fired:
                    episode.alert_levels_fired.add(severity)
                    episode.peak_severity = severity
                    alert = {
                        **episode.to_dict(),
                        "event": "SILENCE_ESCALATION",
                        "new_severity": severity,
                        "explanation": (
                            f"{source} has been continuously silent for "
                            f"{_human(episode.duration_seconds)}."
                        ),
                    }
                    alerts.append(alert)
                    log.warning(
                        "⏱  Silence escalation — %s | %s | %s",
                        source, severity, _human(episode.duration_seconds),
                    )

            else:
                if episode is not None:
                    # Episode ended
                    episode.ended_at = now
                    self._history.append(episode)
                    del self._active[source]

                    if episode.peak_severity != "NONE":
                        alert = {
                            **episode.to_dict(),
                            "event": "SILENCE_RESOLVED",
                            "explanation": (
                                f"{source} resumed traffic after "
                                f"{_human(episode.duration_seconds)} of silence."
                            ),
                        }
                        alerts.append(alert)
                        log.info(
                            "✅ Silence resolved — %s after %s",
                            source, _human(episode.duration_seconds),
                        )

        return alerts

    def active_episodes(self) -> list[dict]:
        """Return all currently-active silence episodes, sorted by duration desc."""
        with self._lock:
            return sorted(
                [ep.to_dict() for ep in self._active.values()],
                key=lambda e: e["duration_seconds"],
                reverse=True,
            )

    def recent_history(self, n: int = 20) -> list[dict]:
        """Return the N most recent completed episodes."""
        with self._lock:
            return [ep.to_dict() for ep in self._history[-n:]]

    def summary(self) -> dict:
        with self._lock:
            active = list(self._active.values())
            return {
                "active_count":    len(active),
                "longest_active":  max((ep.duration_seconds for ep in active), default=0),
                "critical_count":  sum(1 for ep in active if ep.current_severity() == "CRITICAL"),
                "high_count":      sum(1 for ep in active if ep.current_severity() == "HIGH"),
                "total_episodes":  len(self._history),
            }


def _human(seconds: float) -> str:
    """Convert seconds to human-readable string: '17m 3s'."""
    s = int(seconds)
    if s < 60:
        return f"{s}s"
    m, s = divmod(s, 60)
    if m < 60:
        return f"{m}m {s}s"
    h, m = divmod(m, 60)
    return f"{h}h {m}m"
