"""
Host Sensor — monitors a JSON-lines log file for system-level events.

Polls a log file for new entries (written by the simulator or real
tools).  Each JSON line is parsed and converted to the unified Event
schema, then pushed into the shared event_queue.

The sensor can be programmatically disabled/enabled to simulate sensor
failure scenarios.
"""

import os
import time
import json
import threading

from ids.schema import create_event
from ids.utils import setup_logging, SUSPICIOUS_PROCESSES


class HostSensor:
    """
    Watches *log_file* for new JSON-line entries and converts them to Events.
    """

    def __init__(self, event_queue, log_file="logs/host.log"):
        self.event_queue = event_queue
        self.log_file = log_file
        self.logger = setup_logging("host_sensor")
        self.running = False
        self.enabled = True
        self._thread = None
        self._file_pos = 0
        self.events_processed = 0

        # Ensure the log file exists
        os.makedirs(os.path.dirname(log_file) or ".", exist_ok=True)
        if not os.path.exists(log_file):
            with open(log_file, "w"):
                pass

    # ── lifecycle ────────────────────────────────────────────────────────
    def start(self):
        self.running = True
        # Start reading from the current end of file
        self._file_pos = os.path.getsize(self.log_file)
        self._thread = threading.Thread(target=self._run, daemon=True, name="HostSensor")
        self._thread.start()
        self.logger.info(f"Host sensor started — monitoring {self.log_file}")

    def stop(self):
        self.running = False
        if self._thread:
            self._thread.join(timeout=5)
        self.logger.info(
            f"Host sensor stopped — {self.events_processed} events processed"
        )

    def disable(self):
        """Simulate sensor failure."""
        self.enabled = False
        self.logger.warning("Host sensor DISABLED (simulated failure)")

    def enable(self):
        """Re-enable after simulated failure, skipping events written while disabled."""
        try:
            self._file_pos = os.path.getsize(self.log_file)
        except OSError:
            pass
        self.enabled = True
        self.logger.info("Host sensor re-enabled (skipped events written while disabled)")

    # ── internals ────────────────────────────────────────────────────────
    def _run(self):
        while self.running:
            if not self.enabled:
                time.sleep(0.3)
                continue
            try:
                self._read_new_entries()
            except Exception as exc:
                self.logger.error(f"Read error: {exc}")
            time.sleep(0.15)  # poll interval

    def _read_new_entries(self):
        try:
            current_size = os.path.getsize(self.log_file)
        except OSError:
            return
        if current_size <= self._file_pos:
            return

        with open(self.log_file, "r", encoding="utf-8") as fh:
            fh.seek(self._file_pos)
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    event = self._parse_log_entry(data)
                    if event:
                        self.event_queue.put(event)
                        self.events_processed += 1
                except json.JSONDecodeError:
                    self.logger.warning(f"Malformed log line: {line[:80]}")
            self._file_pos = fh.tell()

    def _parse_log_entry(self, data: dict):
        """Convert a raw log dict into a unified Event."""
        event_type = data.get("type", "unknown")
        username = data.get("username", "")
        process = data.get("process", "")
        src_ip = data.get("src_ip", "127.0.0.1")

        # Assign severity hints based on event type
        severity_hint = 0
        if event_type == "login_fail":
            severity_hint = 2
        elif event_type == "sudo_attempt":
            severity_hint = 3
        elif event_type == "suspicious_process" or event_type == "process_exec":
            # Check if the process name is known-suspicious
            if any(sp in process.lower() for sp in SUSPICIOUS_PROCESSES):
                event_type = "suspicious_process"
                severity_hint = 3
            else:
                severity_hint = 0

        return create_event(
            source="host",
            event_type=event_type,
            src_ip=src_ip,
            dst_ip="127.0.0.1",
            username=username,
            process=process,
            severity_hint=severity_hint,
            metadata=data.get("metadata", {}),
        )
