"""
silence_engine.py
------------------
Drop this into your LOGSENTINEL/ folder alongside api.py.

Imports the other 4 silence files:
  silence_fingerprint.py
  silence_duration.py
  silence_correlator.py
  silence_subnet_map.py

Usage in api.py
---------------
    from silence_engine import SilenceEngine

    # At startup (once):
    silence = SilenceEngine()

    # After every detection record is built:
    enrichment = silence.process(record, source="192.168.1.1", pps=pps, bps=bps)
    record.update(enrichment)

New API endpoints to add to api.py
-----------------------------------
    @app.get("/silence/map")
    def get_silence_map():
        return {"hosts": silence.get_subnet_map(), "subnets": silence.get_subnet_summary()}

    @app.get("/silence/episodes")
    def get_silence_episodes():
        return {"active": silence.get_active_episodes(), "summary": silence.get_duration_summary()}

    @app.get("/silence/status")
    def get_silence_status():
        return silence.status()
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from silence_fingerprint      import SilenceFingerprint
from silence_duration         import SilenceDurationTracker
from silence_correlator       import SilenceCorrelator
from silence_subnet_map       import SubnetMap

log = logging.getLogger(__name__)


class SilenceEngine:
    """
    Single object that wires all 4 silence subsystems together.
    One call per detection window — returns enrichment dict to merge into record.
    """

    def __init__(self, fingerprint_path: Optional[Path] = None) -> None:
        # If no path given, persist fingerprints next to this file
        if fingerprint_path is None:
            fingerprint_path = Path(__file__).parent / "silence_fingerprints.json"

        self.fingerprint = SilenceFingerprint(persist_path=fingerprint_path)
        self.duration    = SilenceDurationTracker()
        self.correlator  = SilenceCorrelator()
        self.subnet_map  = SubnetMap()

    def process(
        self,
        record:  dict,
        source:  str        = "unknown",
        pps:     float      = 0.0,
        bps:     float      = 0.0,
        ts:      Optional[datetime] = None,
    ) -> dict:
        """
        Call this after building your detection record.
        Returns a dict — merge it into the record with record.update(result).

        Parameters
        ----------
        record  : your existing detection record (needs "label" key)
        source  : IP or sensor identifier
        pps     : packets per second this window
        bps     : bytes per second this window
        ts      : timestamp (defaults to now UTC)
        """
        if ts is None:
            ts = datetime.now(timezone.utc)

        label     = record.get("label", "BENIGN")
        is_silent = label == "SILENCE"

        # 1. Fingerprint — is this silence unexpected given learned history?
        fp_result = self.fingerprint.observe(
            source=source, pps=pps, bps=bps, is_silent=is_silent, ts=ts,
        )
        unexpected = fp_result["unexpected_silence"]

        # 2. Duration — escalating alerts for long silence
        duration_alerts = self.duration.update(source=source, is_silent=is_silent)

        # 3. Correlator — pre/post attack patterns
        correlations = self.correlator.ingest(record)

        # 4. Subnet map — live host status heatmap
        self.subnet_map.update(
            source=source, is_silent=is_silent, pps=pps, bps=bps,
            expected_active=fp_result["expected_active"],
            unexpected=unexpected,
        )

        # Log anything significant
        if unexpected and is_silent:
            log.warning(
                "🔕 UNEXPECTED SILENCE — %s | severity=%s | ema_active=%.0f%%",
                source, fp_result["severity"], fp_result["ema_active"] * 100,
            )
        for cr in correlations:
            log.warning("🔗 %s [%s] conf=%.0f%%", cr.pattern, cr.severity, cr.confidence)

        return {
            "silence_intel": {
                "source":             source,
                "unexpected_silence": unexpected,
                "fingerprint":        fp_result,
                "duration_alerts":    duration_alerts,
                "correlations":       [r.to_dict() for r in correlations],
                "active_episodes":    self.duration.active_episodes(),
                "duration_summary":   self.duration.summary(),
            }
        }

    # ── Dashboard helpers ───────────────────────────────────────────────

    def get_subnet_map(self) -> list:
        return self.subnet_map.get_map()

    def get_subnet_summary(self) -> list:
        return self.subnet_map.subnet_summary()

    def get_active_episodes(self) -> list:
        return self.duration.active_episodes()

    def get_duration_summary(self) -> dict:
        return self.duration.summary()

    def get_silence_heatmap(self) -> dict:
        return self.fingerprint.silence_heatmap()

    def status(self) -> dict:
        return {
            "tracked_sources": len(self.fingerprint.all_sources()),
            "active_hosts":    self.subnet_map.active_count(),
            "silent_hosts":    self.subnet_map.silent_count(),
            **self.duration.summary(),
        }
