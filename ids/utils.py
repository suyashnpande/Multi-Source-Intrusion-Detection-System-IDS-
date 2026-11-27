"""
Shared utilities, constants, and configuration for the IDS.

All detection thresholds, severity levels, port configs, and helper
functions are centralized here to ensure consistency across modules.
"""

import logging
import os

# ── Severity Levels ──────────────────────────────────────────────────────────
SEVERITY_INFO = "Info"
SEVERITY_LOW = "Low"
SEVERITY_MEDIUM = "Medium"
SEVERITY_HIGH = "High"
SEVERITY_CRITICAL = "Critical"

SEVERITY_ORDER = {
    SEVERITY_INFO: 0,
    SEVERITY_LOW: 1,
    SEVERITY_MEDIUM: 2,
    SEVERITY_HIGH: 3,
    SEVERITY_CRITICAL: 4,
}

# ── Event Type Weights (for score aggregation) ───────────────────────────────
EVENT_WEIGHTS = {
    "connection": 0,
    "connection_to_ssh": 2,
    "port_scan_probe": 1,
    "login_fail": 2,
    "login_success": 0,
    "sudo_attempt": 3,
    "suspicious_process": 3,
    "replay_detected": 3,
    "process_exec": 0,
    "anomaly": 2,
}

# ── Detection Thresholds ─────────────────────────────────────────────────────
FAST_PORT_SCAN_THRESHOLD = 10   # distinct ports in window
FAST_PORT_SCAN_WINDOW = 60      # seconds

SLOW_PORT_SCAN_THRESHOLD = 6
SLOW_PORT_SCAN_WINDOW = 300

SSH_BRUTE_THRESHOLD = 5         # connections to SSH port in window
SSH_BRUTE_WINDOW = 30

LOGIN_BRUTE_THRESHOLD = 5       # failed logins in window
LOGIN_BRUTE_WINDOW = 30

PRIV_ESC_WINDOW = 60            # sudo after failed logins

ANOMALY_Z_THRESHOLD = 3.0
ANOMALY_EPSILON = 0.001
ANOMALY_MIN_SAMPLES = 10        # minimum history before detecting anomalies

# ── Cooldown and Deduplication ────────────────────────────────────────────────
ALERT_COOLDOWN_SECONDS = 30
DEDUP_WINDOW_SECONDS = 60

# ── Network Sensor Ports ─────────────────────────────────────────────────────
SCAN_PORTS = list(range(8001, 8021))   # 20 ports for scan detection
SSH_PORT = 8022
HTTP_PORT = 8080

SENSOR_PORTS = SCAN_PORTS + [SSH_PORT, HTTP_PORT]

# ── Correlation ──────────────────────────────────────────────────────────────
CORRELATION_WINDOW = 60  # seconds

# ── Suspicious Processes ─────────────────────────────────────────────────────
SUSPICIOUS_PROCESSES = [
    "nc", "ncat", "netcat", "nmap", "bash -i", "python -c",
    "perl -e", "ruby -e", "/bin/sh", "reverse_shell", "msfconsole",
    "meterpreter", "hydra", "john", "hashcat",
]

# ── Score-to-Severity Mapping ────────────────────────────────────────────────
def score_to_severity(score: float) -> str:
    """Map a numeric score to a severity level."""
    if score <= 2:
        return SEVERITY_INFO
    elif score <= 4:
        return SEVERITY_LOW
    elif score <= 6:
        return SEVERITY_MEDIUM
    elif score <= 8:
        return SEVERITY_HIGH
    else:
        return SEVERITY_CRITICAL


# ── Logging Setup ────────────────────────────────────────────────────────────
_configured_loggers = set()


def setup_logging(name: str, log_dir: str = "logs") -> logging.Logger:
    """Create a logger with console + file handlers. Idempotent."""
    if name in _configured_loggers:
        return logging.getLogger(name)

    os.makedirs(log_dir, exist_ok=True)
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)

    # Console handler
    ch = logging.StreamHandler()
    ch.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s [%(name)s] %(levelname)s: %(message)s")
    ch.setFormatter(fmt)
    logger.addHandler(ch)

    # File handler
    fh = logging.FileHandler(os.path.join(log_dir, f"{name}.log"), encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(fmt)
    logger.addHandler(fh)

    _configured_loggers.add(name)
    return logger
