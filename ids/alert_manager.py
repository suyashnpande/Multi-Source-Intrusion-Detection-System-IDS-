"""
Alert Manager — severity scoring, deduplication, cooldown, and the
critical-alert gate.

Consumes alert candidates from alert_queue (produced by the Correlation
Engine) and applies the following pipeline:

    1. Deduplication   — same (rule, ip) within DEDUP_WINDOW → suppress
    2. Cooldown        — per-rule cooldown timer
    3. Severity map    — numeric score → Info / Low / Medium / High / Critical
    4. Critical gate   — Critical requires ≥ 2 independent sources; else cap High
    5. Output          — logs/alerts.json  +  console
"""

import os
import json
import time
import threading
import queue as _queue
from datetime import datetime, timezone

from ids.utils import (
    setup_logging,
    score_to_severity,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_ORDER,
    ALERT_COOLDOWN_SECONDS,
    DEDUP_WINDOW_SECONDS,
)


class AlertManager:
    """
    Final stage of the IDS pipeline.  Receives scored alert candidates
    and decides whether to emit, suppress, or downgrade each one.
    """

    def __init__(self, alert_queue, output_file="logs/alerts.json"):
        self.alert_queue = alert_queue
        self.output_file = output_file
        self.logger = setup_logging("alert_manager")
        self.running = False
        self._thread = None

        # Dedup state: (rule, ip) -> last_emit_epoch
        self._dedup_cache: dict[tuple, float] = {}
        # Cooldown state: rule -> last_emit_epoch
        self._cooldown_cache: dict[str, float] = {}

        # All emitted alerts (for metrics collection)
        self.alerts: list[dict] = []

        os.makedirs(os.path.dirname(output_file) or ".", exist_ok=True)

    # ── lifecycle ────────────────────────────────────────────────────────
    def start(self):
        self.running = True
        self._thread = threading.Thread(target=self._run, daemon=True, name="AlertMgr")
        self._thread.start()
        self.logger.info("Alert manager started")

    def stop(self):
        self.running = False
        if self._thread:
            self._thread.join(timeout=5)
        self.logger.info(f"Alert manager stopped — {len(self.alerts)} alerts emitted")

    def clear(self):
        """Reset state between experiments."""
        self.alerts.clear()
        self._dedup_cache.clear()
        self._cooldown_cache.clear()

    # ── main loop ────────────────────────────────────────────────────────
    def _run(self):
        while self.running:
            try:
                candidate = self.alert_queue.get(timeout=0.3)
                self._process(candidate)
            except _queue.Empty:
                pass

    def _process(self, candidate: dict):
        now = time.time()
        rule = candidate["rule"]
        ip = candidate["ip"]
        score = candidate["score"]
        sources = candidate["sources"]

        # 1. Deduplication
        key = (rule, ip)
        if key in self._dedup_cache:
            if now - self._dedup_cache[key] < DEDUP_WINDOW_SECONDS:
                self.logger.debug(f"Dedup suppressed: {rule} for {ip}")
                return

        # 2. Cooldown
        if rule in self._cooldown_cache:
            if now - self._cooldown_cache[rule] < ALERT_COOLDOWN_SECONDS:
                self.logger.debug(f"Cooldown suppressed: {rule}")
                return

        # 3. Severity mapping
        severity = score_to_severity(score)

        # 4. ★ Critical gate — enforce the core security requirement ★
        if severity == SEVERITY_CRITICAL:
            if len(sources) < 2:
                severity = SEVERITY_HIGH
                self.logger.info(
                    f"Downgraded {rule} from Critical → High "
                    f"(only {sources} contributed)"
                )

        # 5. Build and emit the alert
        alert = {
            "alert_id": f"{rule}_{ip}_{int(now)}",
            "timestamp": candidate.get("timestamp", datetime.now(timezone.utc).isoformat()),
            "emit_time": datetime.now(timezone.utc).isoformat(),
            "rule": rule,
            "severity": severity,
            "score": score,
            "sources": sorted(sources),
            "ip": ip,
            "detail": candidate.get("detail", ""),
        }

        self.alerts.append(alert)
        self._dedup_cache[key] = now
        self._cooldown_cache[rule] = now

        # Write to file
        with open(self.output_file, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(alert) + "\n")

        # Console output with color-coded severity
        sev_label = self._colorize(severity)
        self.logger.info(
            f" ALERT [{sev_label}] rule={rule}  ip={ip}  "
            f"score={score}  sources={sorted(sources)}  | {alert['detail']}"
        )

    # ── formatting ───────────────────────────────────────────────────────
    @staticmethod
    def _colorize(severity: str) -> str:
        """Return severity with ANSI color for terminal output."""
        colors = {
            "Info":     "\033[36mInfo\033[0m",
            "Low":      "\033[32mLow\033[0m",
            "Medium":   "\033[33mMedium\033[0m",
            "High":     "\033[91mHigh\033[0m",
            "Critical": "\033[95;1mCritical\033[0m",
        }
        return colors.get(severity, severity)
