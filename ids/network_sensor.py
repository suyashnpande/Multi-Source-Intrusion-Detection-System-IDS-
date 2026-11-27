"""
Network Sensor — multi-port TCP listener using selectors.

Listens on configurable ports (default: 8001-8020 + 8022 + 8080).
Each accepted connection is converted to a unified Event and pushed
into the shared event_queue for the correlation engine.
"""

import socket
import selectors
import threading
import json
import time

from ids.schema import create_event
from ids.utils import setup_logging, SENSOR_PORTS, SSH_PORT


class NetworkSensor:
    """
    Accepts TCP connections on multiple ports via non-blocking I/O.
    Connections to SSH_PORT are tagged as 'connection_to_ssh';
    all others are tagged as 'connection'.
    """

    def __init__(self, event_queue, ports=None):
        self.event_queue = event_queue
        self.ports = ports or SENSOR_PORTS
        self.logger = setup_logging("network_sensor")
        self.running = False
        self.sel = selectors.DefaultSelector()
        self._thread = None
        self.server_sockets = []
        self.connections_accepted = 0

    # ── lifecycle ────────────────────────────────────────────────────────
    def start(self):
        self.running = True
        self._bind_ports()
        self._thread = threading.Thread(target=self._run, daemon=True, name="NetworkSensor")
        self._thread.start()
        self.logger.info(
            f"Network sensor started — listening on {len(self.server_sockets)} ports"
        )

    def stop(self):
        self.running = False
        if self._thread:
            self._thread.join(timeout=5)
        for sock in self.server_sockets:
            try:
                self.sel.unregister(sock)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass
        self.server_sockets.clear()
        self.logger.info(
            f"Network sensor stopped — {self.connections_accepted} total connections"
        )

    # ── internals ────────────────────────────────────────────────────────
    def _bind_ports(self):
        for port in self.ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("127.0.0.1", port))
                sock.listen(32)
                sock.setblocking(False)
                self.sel.register(sock, selectors.EVENT_READ, data=port)
                self.server_sockets.append(sock)
            except OSError as exc:
                self.logger.warning(f"Could not bind port {port}: {exc}")

    def _run(self):
        while self.running:
            try:
                events = self.sel.select(timeout=0.3)
                for key, _ in events:
                    self._accept_connection(key)
            except Exception as exc:
                if self.running:
                    self.logger.error(f"Selector error: {exc}")

    def _accept_connection(self, key):
        try:
            conn, addr = key.fileobj.accept()
            dst_port = key.data
            src_ip, src_port = addr

            # Try to read an optional JSON payload (non-blocking)
            payload = {}
            try:
                conn.settimeout(0.05)
                raw = conn.recv(4096)
                if raw:
                    try:
                        payload = json.loads(raw.decode("utf-8", errors="replace"))
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        pass
            except socket.timeout:
                pass
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

            # Classify event
            if dst_port == SSH_PORT:
                event_type = "connection_to_ssh"
                severity_hint = 2
            else:
                event_type = "connection"
                severity_hint = 0

            event = create_event(
                source="network",
                event_type=event_type,
                src_ip=src_ip,
                dst_ip="127.0.0.1",
                src_port=src_port,
                dst_port=dst_port,
                protocol="TCP",
                severity_hint=severity_hint,
                metadata=payload,
            )

            self.event_queue.put(event)
            self.connections_accepted += 1
            self.logger.debug(
                f"Connection {src_ip}:{src_port} -> :{dst_port} ({event_type})"
            )

        except OSError as exc:
            # Connection may have been reset before accept completed
            self.logger.debug(f"Accept error (benign): {exc}")
