"""
Correlation Engine — rule-based detection + anomaly detection + cross-source
correlation.

Reads events from event_queue, maintains per-IP sliding windows, evaluates
7 rule-based detectors and 1 statistical anomaly detector, and pushes
alert candidates into alert_queue for the Alert Manager.

Rules
-----
1. Fast Port Scan          (network)
2. Slow Port Scan          (network)
3. SSH Brute Force         (network)
4. Login Brute Force       (host)
5. Privilege Escalation    (host)
6. Suspicious Process      (host)
7. Replay Attack           (network)
+  Cross-Source Correlation (network + host)
+  Statistical Anomaly     (any)
"""

import time
import threading
import queue as _queue
from collections import defaultdict, deque
from datetime import datetime, timezone
from statistics import mean, stdev

from ids.schema import Event
from ids.utils import (
    setup_logging,
    FAST_PORT_SCAN_THRESHOLD, FAST_PORT_SCAN_WINDOW,
    SLOW_PORT_SCAN_THRESHOLD, SLOW_PORT_SCAN_WINDOW,
    SSH_BRUTE_THRESHOLD, SSH_BRUTE_WINDOW,
    LOGIN_BRUTE_THRESHOLD, LOGIN_BRUTE_WINDOW,
    PRIV_ESC_WINDOW,
    CORRELATION_WINDOW,
    ANOMALY_Z_THRESHOLD, ANOMALY_EPSILON, ANOMALY_MIN_SAMPLES,
    SUSPICIOUS_PROCESSES,
    SSH_PORT,
    EVENT_WEIGHTS,
)


# ═══════════════════════════════════════════════════════════════════════════════
#  Anomaly Detector  (z-score based)
# ═══════════════════════════════════════════════════════════════════════════════

class AnomalyDetector:
    """
    Lightweight statistical anomaly detector.

    Maintains a rolling history of feature values and flags a value as
    anomalous when its z-score exceeds a threshold.

        z = (value - μ) / (σ + ε)
    """

    def __init__(self, window_size: int = 200, z_threshold: float = ANOMALY_Z_THRESHOLD):
        self.window_size = window_size
        self.z_threshold = z_threshold
        self.history: dict[str, deque] = defaultdict(lambda: deque(maxlen=window_size))

    def update(self, feature: str, value: float):
        """Record a new observation."""
        self.history[feature].append(value)

    def is_anomalous(self, feature: str, value: float) -> tuple[bool, float]:
        """Return (is_anomaly, z_score)."""
        hist = self.history[feature]
        if len(hist) < ANOMALY_MIN_SAMPLES:
            return False, 0.0
        mu = mean(hist)
        sigma = stdev(hist) if len(hist) > 1 else 0.0
        z = (value - mu) / (sigma + ANOMALY_EPSILON)
        return abs(z) > self.z_threshold, z


# ═══════════════════════════════════════════════════════════════════════════════
#  Correlation Engine
# ═══════════════════════════════════════════════════════════════════════════════

class CorrelationEngine:
    """
    Consumes events, evaluates detection rules, and emits alert candidates.

    Each alert candidate is a dict:
        {
            "rule":      str,
            "sources":   set[str],      # {"network"}, {"host"}, or {"network","host"}
            "score":     int,
            "ip":        str,
            "timestamp": str,
            "detail":    str,
        }
    """

    def __init__(self, event_queue, alert_queue):
        self.event_queue = event_queue
        self.alert_queue = alert_queue
        self.logger = setup_logging("correlation")
        self.running = False
        self._thread = None

        # Per-IP sliding windows: ip -> deque[(epoch, Event)]
        self.network_events: dict[str, deque] = defaultdict(deque)
        self.host_events: dict[str, deque] = defaultdict(deque)

        # Replay detection: signature_hash -> first-seen epoch
        self.seen_signatures: dict[str, float] = {}

        # Anomaly detector
        self.anomaly = AnomalyDetector()

        # Per-minute rate counters (reset every 60 s)
        self._rate_counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self._last_rate_reset = time.time()

    # ── lifecycle ────────────────────────────────────────────────────────
    def start(self):
        self.running = True
        self._thread = threading.Thread(target=self._run, daemon=True, name="Correlation")
        self._thread.start()
        self.logger.info("Correlation engine started")

    def stop(self):
        self.running = False
        if self._thread:
            self._thread.join(timeout=5)
        self.logger.info("Correlation engine stopped")

    # ── main loop ────────────────────────────────────────────────────────
    def _run(self):
        while self.running:
            try:
                event = self.event_queue.get(timeout=0.3)
                self._process_event(event)
            except _queue.Empty:
                # Periodically flush rate counters even when idle
                self._maybe_flush_rates(time.time())

    def _process_event(self, event: Event):
        now = time.time()
        ip = event.src_ip

        # Store in the appropriate window
        if event.source == "network":
            self.network_events[ip].append((now, event))
        else:
            self.host_events[ip].append((now, event))

        # Housekeeping
        self._prune_windows(ip, now)
        self._update_rates(event, ip, now)

        # ── Evaluate all rules ───────────────────────────────────────────
        candidates = []
        candidates += self._rule_fast_port_scan(ip, now)
        candidates += self._rule_slow_port_scan(ip, now)
        candidates += self._rule_ssh_brute_force(ip, now)
        candidates += self._rule_login_brute_force(ip, now)
        candidates += self._rule_privilege_escalation(ip, now)
        candidates += self._rule_suspicious_process(ip, event)
        candidates += self._rule_replay_attack(event, now)
        candidates += self._check_anomalies(ip, now)
        candidates += self._cross_source_correlation(ip, now)

        for c in candidates:
            self.alert_queue.put(c)

    # ── window management ────────────────────────────────────────────────
    def _prune_windows(self, ip: str, now: float):
        max_win = max(
            FAST_PORT_SCAN_WINDOW, SLOW_PORT_SCAN_WINDOW,
            PRIV_ESC_WINDOW, CORRELATION_WINDOW
        )
        cutoff = now - max_win
        for dq in (self.network_events[ip], self.host_events[ip]):
            while dq and dq[0][0] < cutoff:
                dq.popleft()

    # ── rate tracking for anomaly detection ──────────────────────────────
    def _update_rates(self, event: Event, ip: str, now: float):
        self._rate_counts[ip]["total"] += 1
        if event.event_type == "login_fail":
            self._rate_counts[ip]["failed_logins"] += 1
        if event.source == "network":
            self._rate_counts[ip]["net_conns"] += 1
        self._maybe_flush_rates(now)

    def _maybe_flush_rates(self, now: float):
        if now - self._last_rate_reset < 60:
            return
        for ip, counts in self._rate_counts.items():
            for feat, val in counts.items():
                self.anomaly.update(f"{ip}:{feat}", val)
        self._rate_counts.clear()
        self._last_rate_reset = now

    # ══════════════════════════════════════════════════════════════════════
    #  RULE 1 — Fast Port Scan
    # ══════════════════════════════════════════════════════════════════════
    def _rule_fast_port_scan(self, ip, now):
        cutoff = now - FAST_PORT_SCAN_WINDOW
        ports = {e.dst_port for t, e in self.network_events[ip] if t >= cutoff}
        if len(ports) >= FAST_PORT_SCAN_THRESHOLD:
            return [self._make_candidate(
                "fast_port_scan", {"network"}, 7, ip,
                f"Fast port scan detected: {len(ports)} distinct ports in {FAST_PORT_SCAN_WINDOW}s",
            )]
        return []

    # ══════════════════════════════════════════════════════════════════════
    #  RULE 2 — Slow Port Scan
    # ══════════════════════════════════════════════════════════════════════
    def _rule_slow_port_scan(self, ip, now):
        cutoff = now - SLOW_PORT_SCAN_WINDOW
        ports = {e.dst_port for t, e in self.network_events[ip] if t >= cutoff}
        if SLOW_PORT_SCAN_THRESHOLD <= len(ports) < FAST_PORT_SCAN_THRESHOLD:
            return [self._make_candidate(
                "slow_port_scan", {"network"}, 5, ip,
                f"Slow port scan detected: {len(ports)} distinct ports in {SLOW_PORT_SCAN_WINDOW}s",
            )]
        return []

    # ══════════════════════════════════════════════════════════════════════
    #  RULE 3 — SSH Brute Force (network-side)
    # ══════════════════════════════════════════════════════════════════════
    def _rule_ssh_brute_force(self, ip, now):
        cutoff = now - SSH_BRUTE_WINDOW
        ssh_conns = [
            e for t, e in self.network_events[ip]
            if t >= cutoff and e.dst_port == SSH_PORT
        ]
        if len(ssh_conns) >= SSH_BRUTE_THRESHOLD:
            return [self._make_candidate(
                "ssh_brute_force", {"network"}, 7, ip,
                f"SSH brute force: {len(ssh_conns)} connections to port {SSH_PORT} in {SSH_BRUTE_WINDOW}s",
            )]
        return []

    # ══════════════════════════════════════════════════════════════════════
    #  RULE 4 — Login Brute Force (host-side)
    # ══════════════════════════════════════════════════════════════════════
    def _rule_login_brute_force(self, ip, now):
        cutoff = now - LOGIN_BRUTE_WINDOW
        fails = [
            e for t, e in self.host_events[ip]
            if t >= cutoff and e.event_type == "login_fail"
        ]
        if len(fails) >= LOGIN_BRUTE_THRESHOLD:
            usernames = {e.username for e in fails}
            return [self._make_candidate(
                "login_brute_force", {"host"}, 7, ip,
                f"Login brute force: {len(fails)} failures for user(s) {usernames} in {LOGIN_BRUTE_WINDOW}s",
            )]
        return []

    # ══════════════════════════════════════════════════════════════════════
    #  RULE 5 — Privilege Escalation
    # ══════════════════════════════════════════════════════════════════════
    def _rule_privilege_escalation(self, ip, now):
        cutoff = now - PRIV_ESC_WINDOW
        recent_host = [(t, e) for t, e in self.host_events[ip] if t >= cutoff]
        has_fails = any(e.event_type == "login_fail" for _, e in recent_host)
        has_sudo = any(e.event_type == "sudo_attempt" for _, e in recent_host)
        if has_fails and has_sudo:
            return [self._make_candidate(
                "privilege_escalation", {"host"}, 8, ip,
                f"Privilege escalation: sudo/su attempt after login failures within {PRIV_ESC_WINDOW}s",
            )]
        return []

    # ══════════════════════════════════════════════════════════════════════
    #  RULE 6 — Suspicious Process Execution
    # ══════════════════════════════════════════════════════════════════════
    def _rule_suspicious_process(self, ip, event):
        if event.source != "host":
            return []
        if event.event_type != "suspicious_process":
            return []
        return [self._make_candidate(
            "suspicious_process", {"host"}, 6, ip,
            f"Suspicious process executed: '{event.process}' by user '{event.username}'",
        )]

    # ══════════════════════════════════════════════════════════════════════
    #  RULE 7 — Replay Attack
    # ══════════════════════════════════════════════════════════════════════
    def _rule_replay_attack(self, event, now):
        # Only consider events with non-empty metadata (payload)
        if not event.metadata:
            return []
        sig = event.signature_hash
        if sig in self.seen_signatures:
            elapsed = now - self.seen_signatures[sig]
            if elapsed > 1.0:  # ignore near-simultaneous duplicates
                return [self._make_candidate(
                    "replay_attack", {event.source}, 6, event.src_ip,
                    f"Replay detected: signature {sig} seen {elapsed:.1f}s ago",
                )]
        else:
            self.seen_signatures[sig] = now
        return []

    # ══════════════════════════════════════════════════════════════════════
    #  Statistical Anomaly Check
    # ══════════════════════════════════════════════════════════════════════
    def _check_anomalies(self, ip, now):
        results = []
        for feat in ("failed_logins", "net_conns", "total"):
            current = self._rate_counts.get(ip, {}).get(feat, 0)
            is_anom, z = self.anomaly.is_anomalous(f"{ip}:{feat}", current)
            if is_anom:
                results.append(self._make_candidate(
                    "statistical_anomaly", {"network", "host"}, 5, ip,
                    f"Anomaly on feature '{feat}': z-score={z:.2f}, value={current}",
                ))
        return results

    # ══════════════════════════════════════════════════════════════════════
    #  Cross-Source Correlation
    # ══════════════════════════════════════════════════════════════════════
    def _cross_source_correlation(self, ip, now):
        """
        If BOTH network AND host sensors report suspicious activity for the
        same IP within the correlation window, emit a high-confidence
        correlated alert.  This is the ONLY path to a Critical alert.
        """
        cutoff = now - CORRELATION_WINDOW
        net_suspicious = [
            e for t, e in self.network_events[ip]
            if t >= cutoff and e.severity_hint > 0
        ]
        host_suspicious = [
            e for t, e in self.host_events[ip]
            if t >= cutoff and e.event_type in (
                "login_fail", "sudo_attempt", "suspicious_process",
            )
        ]
        if net_suspicious and host_suspicious:
            agg = (sum(e.severity_hint for e in net_suspicious) +
                   sum(e.severity_hint for e in host_suspicious))
            score = min(max(agg, 9), 15)  # ≥ 9 → will map to Critical
            return [self._make_candidate(
                "cross_source_correlation",
                {"network", "host"},
                score,
                ip,
                (f"Correlated attack evidence: "
                 f"{len(net_suspicious)} network + {len(host_suspicious)} host events"),
            )]
        return []

    # ── helper ───────────────────────────────────────────────────────────
    @staticmethod
    def _make_candidate(rule, sources, score, ip, detail):
        return {
            "rule": rule,
            "sources": sources,
            "score": score,
            "ip": ip,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "detail": detail,
        }
