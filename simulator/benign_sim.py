"""
Benign Traffic Simulator — generates normal network and host activity.

Used to establish a baseline so that the anomaly detector learns
"normal" behaviour before attack scenarios run.
"""

import socket
import json
import time
import uuid
import random
from datetime import datetime, timezone

from ids.utils import HTTP_PORT


def generate_benign_network(count: int = 30, delay: float = 0.2):
    """Make normal HTTP-like connections to port 8080."""
    for _ in range(count):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1)
            s.connect(("127.0.0.1", HTTP_PORT))
            # Simulate a normal HTTP request payload (unique req_id prevents replay false positives)
            payload = json.dumps({
                "action": "page_view",
                "path": f"/page/{random.randint(1,100)}",
                "req_id": str(uuid.uuid4()),
            })
            s.sendall(payload.encode())
            s.close()
        except Exception:
            pass
        time.sleep(delay)


def generate_benign_host(log_file: str, count: int = 30, delay: float = 0.2):
    """Write normal login / process / file-access events to the host log."""
    # Expanded user pool and realistic internal IPs
    normal_users = ["alice", "bob", "charlie", "dave", "eve", "frank", "grace"]
    normal_procs = ["sshd", "cron", "systemd", "nginx", "python3",
                    "node", "postgres", "redis-server", "dockerd", "java"]
    benign_ips   = ["10.0.0.5", "10.0.0.12", "192.168.1.30",
                    "192.168.1.45", "172.16.0.8"]
    # More event variety for a richer baseline
    event_types  = ["login_success", "login_success", "process_exec",
                    "file_access", "logout"]

    for _ in range(count):
        etype = random.choice(event_types)
        entry = {
            "type": etype,
            "username": random.choice(normal_users),
            "src_ip": random.choice(benign_ips),
            "process": random.choice(normal_procs) if etype == "process_exec" else "",
            "file": f"/var/log/app_{random.randint(1,20)}.log" if etype == "file_access" else "",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "metadata": {"session_id": str(uuid.uuid4())[:8]},
        }
        with open(log_file, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        time.sleep(delay)


def run_benign_baseline(log_file: str, net_count: int = 30, host_count: int = 30):
    """Run both benign generators sequentially."""
    import threading

    t1 = threading.Thread(target=generate_benign_network, args=(net_count, 0.15))
    t2 = threading.Thread(target=generate_benign_host, args=(log_file, host_count, 0.15))
    t1.start()
    t2.start()
    t1.join()
    t2.join()
