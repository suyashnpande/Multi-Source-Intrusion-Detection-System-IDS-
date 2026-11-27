"""
Experiment Runner — orchestrates IDS components, executes attack scenarios,
and computes evaluation metrics (Precision, Recall, F1, FPR, FNR, latency,
CPU/memory).

Workflow per scenario
---------------------
1. Start all IDS components
2. Run benign baseline traffic
3. Execute attack scenario
4. Wait for processing
5. Collect alerts and compare against ground truth
6. Compute and display metrics
7. Stop all components and reset
"""

import os
import sys
import json
import time
import queue
import threading
from datetime import datetime, timezone

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

from ids.network_sensor import NetworkSensor
from ids.host_sensor import HostSensor
from ids.correlation import CorrelationEngine
from ids.alert_manager import AlertManager
from ids.utils import setup_logging, SEVERITY_ORDER

from simulator.benign_sim import run_benign_baseline
from simulator.attack_sim import (
    brute_force_attack,
    port_scan_attack,
    noise_injection_attack,
    replay_attack,
    sensor_failure_attack,
)

LOG_FILE = "logs/host.log"
ALERT_FILE = "logs/alerts.json"


class ExperimentRunner:
    """Manages the lifecycle of IDS components and runs experiments."""

    def __init__(self):
        self.logger = setup_logging("experiment")
        self.results = []

    # ── run all scenarios ────────────────────────────────────────────────
    def run_all(self):
        scenarios = [
            "brute_force",
            "port_scan",
            "noise_injection",
            "replay_attack",
            "sensor_failure",
        ]
        print("\n" + "=" * 72)
        print("  MULTI-SOURCE IDS — EXPERIMENT SUITE")
        print("=" * 72 + "\n")

        for name in scenarios:
            self.run_scenario(name)
            print()

        self._print_summary()
        self._save_results()

    # ── run single scenario ──────────────────────────────────────────────
    def run_scenario(self, name: str):
        print(f"\n{'─' * 60}")
        print(f"  SCENARIO: {name.upper()}")
        print(f"{'─' * 60}")

        # Clean slate
        self._reset_logs()

        # Create shared queues
        event_q = queue.Queue()
        alert_q = queue.Queue()

        # Instantiate components
        net_sensor = NetworkSensor(event_q)
        host_sensor = HostSensor(event_q, LOG_FILE)
        correlation = CorrelationEngine(event_q, alert_q)
        alert_mgr = AlertManager(alert_q, ALERT_FILE)

        # Start everything
        net_sensor.start()
        host_sensor.start()
        correlation.start()
        alert_mgr.start()
        time.sleep(0.5)

        # Measure resource usage
        cpu_before = _cpu_percent()
        mem_before = _mem_mb()

        # Phase 1: benign baseline
        self.logger.info("Generating benign baseline...")
        run_benign_baseline(LOG_FILE, net_count=20, host_count=20)
        time.sleep(1.5)

        # Record baseline alerts (should ideally be 0)
        baseline_alerts = len(alert_mgr.alerts)

        # Phase 2: attack
        self.logger.info(f"Executing attack scenario: {name}")
        attack_start = time.time()
        attack_meta = self._dispatch_scenario(name, host_sensor)
        time.sleep(2.5)  # let events propagate
        attack_end = time.time()

        # Resource usage after
        cpu_after = _cpu_percent()
        mem_after = _mem_mb()

        # Collect alerts
        attack_alerts = alert_mgr.alerts[baseline_alerts:]

        # Compute metrics
        metrics = self._compute_metrics(
            attack_meta, attack_alerts, baseline_alerts, alert_mgr.alerts,
            attack_start, attack_end, cpu_before, cpu_after, mem_before, mem_after,
        )

        # Check sensor failure constraint
        if name == "sensor_failure":
            self._check_sensor_failure_constraint(attack_alerts, metrics)

        self.results.append(metrics)
        self._print_metrics(metrics)

        # Stop everything
        alert_mgr.stop()
        correlation.stop()
        host_sensor.stop()
        net_sensor.stop()

    # ── scenario dispatcher ──────────────────────────────────────────────
    def _dispatch_scenario(self, name, host_sensor):
        if name == "brute_force":
            return brute_force_attack(LOG_FILE)
        elif name == "port_scan":
            return port_scan_attack()
        elif name == "noise_injection":
            return noise_injection_attack(LOG_FILE)
        elif name == "replay_attack":
            return replay_attack()
        elif name == "sensor_failure":
            return sensor_failure_attack(host_sensor, LOG_FILE)
        else:
            raise ValueError(f"Unknown scenario: {name}")

    # ── metrics computation ──────────────────────────────────────────────
    def _compute_metrics(self, atk_meta, atk_alerts, baseline_count,
                         all_alerts, atk_start, atk_end,
                         cpu_before, cpu_after, mem_before, mem_after):
        expected_rules = atk_meta.get("expected_rules", set())
        scenario = atk_meta["scenario"]

        # True Positives: alerts during attack whose rule is expected
        tp = sum(1 for a in atk_alerts if a["rule"] in expected_rules)
        # False Positives: alerts during baseline + attack alerts with unexpected rules
        fp_baseline = baseline_count
        fp_attack = sum(1 for a in atk_alerts if a["rule"] not in expected_rules)
        fp = fp_baseline + fp_attack
        # False Negatives: expected rules that didn't fire
        fired_rules = {a["rule"] for a in atk_alerts}
        fn = sum(1 for r in expected_rules if r not in fired_rules)
        # True Negatives (approximate): benign events - baseline false alarms
        tn = max(0, 20 - fp_baseline)  # 20 benign events in baseline

        precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        f1 = (2 * precision * recall / (precision + recall)
               if (precision + recall) > 0 else 0.0)
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

        # Alert latency
        if atk_alerts:
            first_alert_time_str = atk_alerts[0].get("emit_time", "")
            try:
                first_alert_dt = datetime.fromisoformat(first_alert_time_str)
                latency_ms = (first_alert_dt.timestamp() - atk_meta["start_time"]) * 1000
            except Exception:
                latency_ms = -1
        else:
            latency_ms = -1

        return {
            "scenario": scenario,
            "expected_rules": sorted(expected_rules),
            "fired_rules": sorted(fired_rules),
            "total_alerts": len(atk_alerts),
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "fpr": round(fpr, 4),
            "fnr": round(fnr, 4),
            "alert_latency_ms": round(latency_ms, 1),
            "cpu_usage_percent": round((cpu_before + cpu_after) / 2, 1) if cpu_before >= 0 else "N/A",
            "memory_usage_mb": round(max(mem_before, mem_after), 1) if mem_before >= 0 else "N/A",
            "alerts": atk_alerts,
        }

    def _check_sensor_failure_constraint(self, alerts, metrics):
        """Verify that no alert exceeds High when only one sensor is active."""
        for a in alerts:
            if SEVERITY_ORDER.get(a["severity"], 0) > SEVERITY_ORDER["High"]:
                metrics["sensor_failure_violation"] = True
                self.logger.error(
                    f"VIOLATION: Alert {a['rule']} has severity {a['severity']} "
                    f"but should be ≤ High during sensor failure!"
                )
                return
        metrics["sensor_failure_violation"] = False
        self.logger.info("✓ Sensor failure constraint satisfied (max severity = High)")

    # ── output ───────────────────────────────────────────────────────────
    def _print_metrics(self, m):
        print(f"\n  Results for: {m['scenario']}")
        print(f"  {'─' * 45}")
        print(f"  Expected rules : {m['expected_rules']}")
        print(f"  Fired rules    : {m['fired_rules']}")
        print(f"  Alerts         : {m['total_alerts']}")
        print(f"  TP={m['tp']}  FP={m['fp']}  FN={m['fn']}  TN={m['tn']}")
        print(f"  Precision : {m['precision']:.4f}")
        print(f"  Recall    : {m['recall']:.4f}")
        print(f"  F1-Score  : {m['f1_score']:.4f}")
        print(f"  FPR       : {m['fpr']:.4f}")
        print(f"  FNR       : {m['fnr']:.4f}")
        print(f"  Alert Latency : {m['alert_latency_ms']} ms")
        print(f"  CPU Usage : {m['cpu_usage_percent']}%")
        print(f"  Memory    : {m['memory_usage_mb']} MB")
        if "sensor_failure_violation" in m:
            status = "FAIL ✗" if m["sensor_failure_violation"] else "PASS ✓"
            print(f"  Sensor Failure Constraint: {status}")

    def _print_summary(self):
        print("\n" + "=" * 72)
        print("  SUMMARY")
        print("=" * 72)
        header = f"  {'Scenario':<20} {'Prec':>7} {'Rec':>7} {'F1':>7} {'FPR':>7} {'Alerts':>7}"
        print(header)
        print(f"  {'─' * 58}")
        for m in self.results:
            print(
                f"  {m['scenario']:<20} "
                f"{m['precision']:>7.4f} "
                f"{m['recall']:>7.4f} "
                f"{m['f1_score']:>7.4f} "
                f"{m['fpr']:>7.4f} "
                f"{m['total_alerts']:>7}"
            )
        print()

    def _save_results(self):
        out = "logs/experiment_results.json"
        # Drop alert objects for JSON serialization
        serializable = []
        for m in self.results:
            entry = {k: v for k, v in m.items() if k != "alerts"}
            serializable.append(entry)
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(serializable, fh, indent=2)
        print(f"  Results saved to {out}\n")

    def _reset_logs(self):
        """Clean log files between experiments."""
        for f in [LOG_FILE, ALERT_FILE]:
            try:
                open(f, "w").close()
            except Exception:
                pass


# ── resource helpers ─────────────────────────────────────────────────────────

def _cpu_percent() -> float:
    if HAS_PSUTIL:
        return psutil.cpu_percent(interval=0.5)
    return -1


def _mem_mb() -> float:
    if HAS_PSUTIL:
        proc = psutil.Process(os.getpid())
        return proc.memory_info().rss / (1024 * 1024)
    return -1


# allow running directly
if __name__ == "__main__":
    runner = ExperimentRunner()
    if len(sys.argv) > 1:
        runner.run_scenario(sys.argv[1])
    else:
        runner.run_all()
