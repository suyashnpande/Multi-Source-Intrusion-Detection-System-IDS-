"""
Unified JSON-based event schema for the IDS.

Every module (sensors, correlation, alerts, simulator) uses this single
schema.  Events are created via create_event(), validated with
validate_event(), and can be round-tripped through JSON.
"""

import uuid
import json
import hashlib
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from typing import Dict, Any


@dataclass
class Event:
    """
    Unified event object shared across all IDS components.

    Fields
    ------
    event_id        Unique identifier (UUID4).
    timestamp       ISO-8601 UTC timestamp.
    source          Origin sensor: "network" or "host".
    event_type      Semantic label, e.g. "login_fail", "connection_to_ssh".
    src_ip / dst_ip Source and destination IP addresses.
    src_port/dst_port  Port numbers.
    protocol        Transport protocol (TCP / UDP / ICMP).
    username        Relevant user (host events).
    process         Relevant process name (host events).
    severity_hint   Numeric hint 0-10 from the originating sensor.
    metadata        Arbitrary extra data (payload, session info, etc.).
    signature_hash  Content-based hash for replay detection.
    """

    event_id: str
    timestamp: str
    source: str
    event_type: str
    src_ip: str = "0.0.0.0"
    dst_ip: str = "127.0.0.1"
    src_port: int = 0
    dst_port: int = 0
    protocol: str = "TCP"
    username: str = ""
    process: str = ""
    severity_hint: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)
    signature_hash: str = ""

    def __post_init__(self):
        if not self.signature_hash:
            self.signature_hash = self._compute_hash()

    # ── hashing ──────────────────────────────────────────────────────────
    def _compute_hash(self) -> str:
        """Content-based hash ignoring event_id and timestamp (replay-safe)."""
        content = (
            f"{self.source}:{self.event_type}:{self.src_ip}:{self.dst_ip}"
            f":{self.dst_port}:{self.username}:{self.process}"
            f":{json.dumps(self.metadata, sort_keys=True)}"
        )
        return hashlib.sha256(content.encode()).hexdigest()[:16]

    # ── serialization ────────────────────────────────────────────────────
    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict())


# ── Factory & helpers ────────────────────────────────────────────────────────

def create_event(source: str, event_type: str, **kwargs) -> Event:
    """Create a new Event with auto-generated id/timestamp."""
    if source not in ("network", "host"):
        raise ValueError(f"Invalid source '{source}'; must be 'network' or 'host'.")
    return Event(
        event_id=str(uuid.uuid4()),
        timestamp=datetime.now(timezone.utc).isoformat(),
        source=source,
        event_type=event_type,
        **kwargs,
    )


def validate_event(event: Event) -> bool:
    """Return True if all required fields are properly set."""
    if not event.event_id or not event.timestamp:
        return False
    if event.source not in ("network", "host"):
        return False
    if not event.event_type:
        return False
    return True


def event_from_dict(data: dict) -> Event:
    """Reconstruct an Event from a plain dict."""
    return Event(**data)


def event_from_json(json_str: str) -> Event:
    """Reconstruct an Event from a JSON string."""
    return event_from_dict(json.loads(json_str))
