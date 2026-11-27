"""
Attack Simulator — five reproducible attack scenarios.

Each function simulates a specific adversary behaviour and returns
metadata about the attack (timing, expected rules) so the experiment
runner can compute ground-truth metrics.

Scenarios
---------
1. brute_force      — rapid SSH connections + failed login host entries
2. port_scan        — connect to many ports rapidly
3. noise_injection  — brute-force mixed with heavy benign noise
4. replay_attack    — resend captured payload after delay
5. sensor_failure   — disable host sensor mid-attack
"""

import socket
import json
import time
import random
from datetime import datetime, timezone

from ids.utils import SSH_PORT, HTTP_PORT, SCAN_PORTS


def _ts():
    return datetime.now(timezone.utc).isoformat()


def _write_host(log_file, entry):
    with open(log_file, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


def _tcp_connect(port, payload=None, timeout=0.5):
    """Open a TCP connection to localhost:port, optionally sending payload."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(("127.0.0.1", port))
        if payload:
            s.sendall(json.dumps(payload).encode())
        s.close()
    except Exception:
        pass


# ═══════════════════════════════════════════════════════════════════════════════
#  Scenario 1 — Brute-Force Attack
# ═══════════════════════════════════════════════════════════════════════════════

def brute_force_attack(log_file: str, count: int = 30, delay: float = 0.08):
    """
    Simulate brute-force: rapid SSH connections + failed logins.
    Generates BOTH network and host events → enables cross-source correlation.

    Expected rules: ssh_brute_force, login_brute_force, cross_source_correlation
    """
    start = time.time()
    # Different attacker usernames and distributed source IPs
    usernames   = ["administrator", "support", "oracle", "postgres", "pi",
                   "ubuntu", "deploy", "git", "jenkins", "vagrant"]
    attacker_ips = ["203.0.113.5", "198.51.100.22", "192.0.2.88"]

    for i in range(count):
        # Network: connect to SSH port
        _tcp_connect(SSH_PORT)

        # Host: write failed login with varied IPs and usernames
        _write_host(log_file, {
            "type": "login_fail",
            "username": random.choice(usernames),
            "src_ip": random.choice(attacker_ips),
            "timestamp": _ts(),
            "metadata": {"attempt": i + 1, "pw_hash": f"hash_{random.randint(1000,9999)}"},
        })
        time.sleep(delay)

    end = time.time()
    return {
        "scenario": "brute_force",
        "start_time": start,
        "end_time": end,
        "events_generated": count * 2,  # network + host
        "expected_rules": {
            "ssh_brute_force", "login_brute_force", "cross_source_correlation"
        },
    }


# ═══════════════════════════════════════════════════════════════════════════════
#  Scenario 2 — Port Scan
# ═══════════════════════════════════════════════════════════════════════════════

def port_scan_attack(delay: float = 0.03):
    """
    Simulate fast port scan: connect to all scan ports quickly.
    Only generates network events → max severity High.

    Expected rules: fast_port_scan
    """
    start = time.time()
    # Use the standard SCAN_PORTS list but add a few extra uncommon ones
    extra_ports = [8443, 9200, 5601, 3306, 5432, 6379, 27017]
    ports = list(set(SCAN_PORTS + extra_ports))
    random.shuffle(ports)

    for port in ports:
        _tcp_connect(port, timeout=0.2)
        time.sleep(delay)

    end = time.time()
    return {
        "scenario": "port_scan",
        "start_time": start,
        "end_time": end,
        "events_generated": len(ports),
        "expected_rules": {"fast_port_scan", "slow_port_scan"},
    }


# ═══════════════════════════════════════════════════════════════════════════════
#  Scenario 3 — Noise Injection
# ═══════════════════════════════════════════════════════════════════════════════

def noise_injection_attack(log_file: str, attack_count: int = 10,
                           noise_count: int = 60, delay: float = 0.06):
    """
    Mix brute-force attempts with heavy benign noise.
    Higher noise ratio tests IDS signal-to-noise robustness.

    Expected rules: ssh_brute_force, login_brute_force, cross_source_correlation
    """
    start = time.time()
    attacker_ips = ["203.0.113.15", "198.51.100.7"]
    noise_users  = ["alice", "bob", "carol", "dave", "erin", "frank"]
    actions = (
        [("attack", i) for i in range(attack_count)]
        + [("noise", i) for i in range(noise_count)]
    )
    random.shuffle(actions)

    for kind, idx in actions:
        if kind == "attack":
            _tcp_connect(SSH_PORT)
            _write_host(log_file, {
                "type": "login_fail",
                "username": random.choice(["admin", "root", "oracle"]),
                "src_ip": random.choice(attacker_ips),
                "timestamp": _ts(),
                "metadata": {"idx": idx},
            })
        else:
            _tcp_connect(HTTP_PORT)
            _write_host(log_file, {
                "type": random.choice(["login_success", "file_access", "logout"]),
                "username": random.choice(noise_users),
                "src_ip": "10.0.0." + str(random.randint(1, 50)),
                "timestamp": _ts(),
                "metadata": {},
            })
        time.sleep(delay)

    end = time.time()
    return {
        "scenario": "noise_injection",
        "start_time": start,
        "end_time": end,
        "events_generated": (attack_count + noise_count) * 2,
        "expected_rules": {
            "ssh_brute_force", "login_brute_force", "cross_source_correlation"
        },
    }


# ═══════════════════════════════════════════════════════════════════════════════
#  Scenario 4 — Replay Attack
# ═══════════════════════════════════════════════════════════════════════════════

def replay_attack(delay_between: float = 2.0, repeat: int = 4):
    """
    Send a connection with a specific payload, wait, then resend
    the exact same payload — triggering replay detection.

    Expected rules: replay_attack
    """
    start = time.time()
    # Different session token and action to produce a fresh replay signature
    payload = {
        "session": "sess-d4f91a-replay",
        "action": "transfer_funds",
        "token": "Bearer_T0K3N_2025",
        "amount": 99999,
    }

    # Original request
    _tcp_connect(HTTP_PORT, payload=payload)
    time.sleep(delay_between)

    # More replays with shorter inter-replay delay
    for _ in range(repeat):
        _tcp_connect(HTTP_PORT, payload=payload)
        time.sleep(0.3)

    end = time.time()
    return {
        "scenario": "replay_attack",
        "start_time": start,
        "end_time": end,
        "events_generated": 1 + repeat,
        "expected_rules": {"replay_attack"},
    }


# ═══════════════════════════════════════════════════════════════════════════════
#  Scenario 5 — Sensor Failure
# ═══════════════════════════════════════════════════════════════════════════════

def sensor_failure_attack(host_sensor, log_file: str,
                          count: int = 30, delay: float = 0.08):
    """
    Disable the host sensor, then launch a brute-force attack.
    Only network evidence is visible → severity MUST NOT exceed High.

    Expected rules: ssh_brute_force (but NOT cross_source_correlation)
    """
    start = time.time()

    # Disable host sensor
    host_sensor.disable()
    time.sleep(0.5)

    attacker_ips = ["203.0.113.99", "198.51.100.55", "192.0.2.11"]
    for i in range(count):
        _tcp_connect(SSH_PORT)
        # Still write host logs (but sensor won't read them)
        _write_host(log_file, {
            "type": "login_fail",
            "username": random.choice(["root", "admin", "pi", "test"]),
            "src_ip": random.choice(attacker_ips),
            "timestamp": _ts(),
            "metadata": {"attempt": i + 1, "blind": True},
        })
        time.sleep(delay)

    # Wait a bit, then re-enable
    time.sleep(1.0)
    host_sensor.enable()

    end = time.time()
    return {
        "scenario": "sensor_failure",
        "start_time": start,
        "end_time": end,
        "events_generated": count * 2,
        "expected_rules": {"ssh_brute_force"},
        "must_not_exceed": "High",
    }
