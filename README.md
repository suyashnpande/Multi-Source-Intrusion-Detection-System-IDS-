# Multi-Source Intrusion Detection System (IDS)

A lightweight IDS that correlates network traffic and host log evidence to detect attacks with high confidence and low false positives.

**Course**: CS8.403 — System and Network Security, IIIT Hyderabad

## Architecture

```
┌──────────────────┐     ┌──────────────────┐
│  Network Sensor  │     │   Host Sensor    │
│ (TCP multi-port) │     │ (log file watch) │
└────────┬─────────┘     └────────┬─────────┘
         │    event_queue (JSON)  │
         └──────────┬─────────────┘
                    ▼
         ┌──────────────────────┐
         │  Correlation Engine  │
         │  7 rules + anomaly   │
         │  + cross-source      │
         └──────────┬───────────┘
                    │ alert_queue
                    ▼
         ┌──────────────────────┐
         │    Alert Manager     │
         │ severity · dedup ·   │
         │ cooldown · critical  │
         │        gate          │
         └──────────────────────┘
```

### Components

| Component | File | Description |
|-----------|------|-------------|
| Event Schema | `ids/schema.py` | Unified JSON event format used by all modules |
| Network Sensor | `ids/network_sensor.py` | Multi-port TCP listener using `selectors` |
| Host Sensor | `ids/host_sensor.py` | Polls JSON-lines log file for host events |
| Correlation Engine | `ids/correlation.py` | 7 rule-based detectors + z-score anomaly + cross-source correlation |
| Alert Manager | `ids/alert_manager.py` | Severity scoring, dedup, cooldown, and critical-alert gate |
| Benign Simulator | `simulator/benign_sim.py` | Generates normal baseline traffic |
| Attack Simulator | `simulator/attack_sim.py` | 5 reproducible attack scenarios |
| Experiment Runner | `experiments/run_experiment.py` | Orchestrates experiments and computes metrics |
| Main | `main.py` | CLI entry point |

## Requirements

- **Python 3.10+**
- **psutil** (for CPU/memory metrics)
- No external IDS frameworks (Snort/Suricata)

## Setup

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run all experiments
python main.py

# 3. Run a specific scenario
python main.py --scenario brute_force

# 4. List available scenarios
python main.py --list
```

## Attack Scenarios

| # | Scenario | Description | Sources | Max Severity |
|---|----------|-------------|---------|-------------|
| 1 | `brute_force` | Rapid SSH connections + failed logins | Network + Host | Critical |
| 2 | `port_scan` | Connect to 20 ports rapidly | Network only | High |
| 3 | `noise_injection` | Brute force mixed with benign noise | Network + Host | Critical |
| 4 | `replay_attack` | Resend captured payloads after delay | Network | High |
| 5 | `sensor_failure` | Host sensor disabled mid-attack | Network only | High (enforced) |

## Detection Rules

| # | Rule | Source | Threshold |
|---|------|--------|-----------|
| 1 | Fast Port Scan | Network | ≥10 distinct ports in 60s |
| 2 | Slow Port Scan | Network | ≥6 distinct ports in 300s |
| 3 | SSH Brute Force | Network | ≥5 SSH connections in 30s |
| 4 | Login Brute Force | Host | ≥5 failed logins in 30s |
| 5 | Privilege Escalation | Host | sudo after failed logins within 60s |
| 6 | Suspicious Process | Host | Known malicious process names |
| 7 | Replay Attack | Network | Duplicate payload signature hash |
| + | Cross-Source Correlation | Both | Suspicious events from both sensors |
| + | Statistical Anomaly | Both | Z-score > 3.0 on rate features |

## Severity Levels

| Score | Severity |
|-------|----------|
| 0–2 | Info |
| 3–4 | Low |
| 5–6 | Medium |
| 7–8 | High |
| 9+ | Critical (requires ≥2 sources) |

## Metrics

Each experiment reports:
- **Precision, Recall, F1-score**
- **False Positive Rate (FPR) and False Negative Rate (FNR)**
- **Alert generation latency** (ms from attack start to first alert)
- **CPU and memory usage**

Results are saved to `logs/experiment_results.json`.

## Output Files

| File | Contents |
|------|----------|
| `logs/alerts.json` | All emitted alerts (JSON-lines) |
| `logs/host.log` | Synthetic host event log |
| `logs/experiment_results.json` | Aggregated metrics per scenario |
| `logs/*.log` | Per-component debug logs |

## Event Schema

All modules use this unified JSON format:

```json
{
  "event_id": "uuid4",
  "timestamp": "ISO-8601",
  "source": "network | host",
  "event_type": "connection | login_fail | ...",
  "src_ip": "127.0.0.1",
  "dst_ip": "127.0.0.1",
  "src_port": 0,
  "dst_port": 8022,
  "protocol": "TCP",
  "username": "",
  "process": "",
  "severity_hint": 0,
  "metadata": {},
  "signature_hash": "content-based hash"
}
```
