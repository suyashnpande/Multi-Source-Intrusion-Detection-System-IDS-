# Security Design Document

## 1. Threat Model

### Adversary Capabilities

The system is designed to defend against an adversary who:

- **Can perform brute-force login attempts** via SSH or other services
- **Can conduct port scans** (both fast and slow/stealthy variants)
- **Can replay captured network traffic** with slight timestamp modifications
- **Can inject noise** (benign-looking events) to hide malicious activity
- **Can temporarily disable one sensor** but not compromise the entire system

The adversary is assumed to have **limited capabilities** — they cannot:
- Modify IDS components or their configuration
- Fully compromise both sensors simultaneously
- Tamper with the correlation engine or alert manager

### Attack Surface

| Surface | Risk | Mitigation |
|---------|------|------------|
| Network ports (8001-8080) | Port scanning, brute force | Flow-level analysis, rate detection |
| Host log file | Log injection, replay | Schema validation, signature hashing |
| Single sensor | Sensor failure/compromise | Multi-source correlation requirement |
| Alert channel | Alert flooding | Deduplication + cooldown timers |

## 2. Core Security Principle: Multi-Source Correlation

The fundamental security design decision is the **critical alert gate**:

> **A Critical alert is ONLY raised when evidence from at least two independent
> sources (network AND host) agrees within a 60-second time window.**

### Why This Matters

1. **Reduces false positives**: A single sensor seeing suspicious activity may be noise,
   misconfiguration, or a low-confidence signal. Requiring corroboration dramatically
   reduces false alarms.

2. **Defeats evasion**: An attacker who only evades one sensor (e.g., encrypts network
   traffic but triggers host events) will still be detected through the other channel.

3. **Handles sensor failure gracefully**: If one sensor is disabled or compromised,
   the system automatically caps alerts at High severity instead of generating
   misleading Critical alerts.

### Implementation

```python
# In alert_manager.py — the critical gate
if severity == SEVERITY_CRITICAL:
    if len(sources) < 2:
        severity = SEVERITY_HIGH  # Downgrade
```

This is enforced as the **final step** before alert emission, making it impossible
to bypass through scoring manipulation.

## 3. Detection Strategy

### Rule-Based Detection (Deterministic)

Seven hand-crafted rules target specific attack patterns:

| Rule | Rationale |
|------|-----------|
| Fast Port Scan | Detects aggressive reconnaissance (≥10 ports in 60s) |
| Slow Port Scan | Catches stealthy scans that spread over minutes (≥6 ports in 300s) |
| SSH Brute Force | Rapid SSH connection attempts indicate credential stuffing |
| Login Brute Force | Multiple failed logins from host logs confirm brute-force |
| Privilege Escalation | sudo after failed logins suggests credential compromise + escalation |
| Suspicious Process | Known attacker tools (nc, nmap, etc.) indicate post-exploitation |
| Replay Attack | Content-based hashing detects replayed payloads regardless of timestamps |

### Statistical Anomaly Detection

A z-score based anomaly detector provides a second detection layer:

```
z = (observed_value - μ) / (σ + ε)
```

Features monitored:
- Failed login frequency per minute
- Network connection rate per IP per minute
- Total event rate per IP

An anomaly is flagged when |z| > 3.0, indicating the observed rate is more than
3 standard deviations from the historical mean.

**ε = 0.001** prevents division-by-zero for low-variance features.

## 4. Scoring Model

Alert severity is derived from a numeric score:

```
score(IP, time_window) = Σ weight(event)
```

The scoring model aggregates evidence from all events in the sliding window
for a given source IP:

| Score Range | Severity |
|-------------|----------|
| 0–2 | Info |
| 3–4 | Low |
| 5–6 | Medium |
| 7–8 | High |
| 9+ | Critical* |

*\*Critical only if ≥2 sources contributed evidence.*

## 5. Anti-Evasion Measures

### Against Noise Injection
The correlation engine uses **weighted scoring** and **anomaly detection** together.
Even if an attacker generates high volumes of benign traffic, the suspicious events
still accumulate score within the sliding window.

### Against Slow Attacks
The system uses **multiple time windows** (30s, 60s, 300s) to catch both burst and
slow-drip attacks. The slow port scan rule specifically targets stealthy scans.

### Against Replay Attacks
Each event has a **content-based signature hash** (SHA-256 of source + type + payload).
When a hash reappears after a delay, it's flagged as a replay regardless of the new
timestamp.

### Against Sensor Evasion
The **critical gate** ensures that evading one sensor only reduces alert severity —
it doesn't eliminate detection entirely. If only network evidence exists, the
attacker is still detected at High severity.

## 6. Alert Flooding Prevention

Two mechanisms prevent the alert manager from being overwhelmed:

1. **Deduplication**: Same (rule, IP) combination within 60 seconds → suppressed.
   This prevents one ongoing attack from generating hundreds of identical alerts.

2. **Cooldown**: Per-rule cooldown of 30 seconds. Even different IPs triggering the
   same rule will be rate-limited.

## 7. Data Integrity

### Event Schema Enforcement
All modules use a **single schema definition** (`ids/schema.py`). Events are
validated before processing. Malformed log entries are logged and discarded.

### Immutable Event IDs
Each event gets a UUID4 that cannot be predicted or forged. The `signature_hash`
is derived from content fields only, not the event ID or timestamp, making it
resilient to timestamp manipulation.

## 8. Known Limitations

1. **Single-machine deployment**: All components run on localhost. A distributed
   attacker model is out of scope.

2. **No encryption**: Inter-component communication uses in-memory queues (thread-safe
   but not encrypted). Acceptable for single-machine deployment.

3. **Anomaly detector cold-start**: Requires ~10 observations before producing
   meaningful z-scores. The benign baseline phase addresses this.

4. **Static rule thresholds**: Thresholds are configured at startup. Adaptive
   thresholds could improve detection but add complexity.
