"""Strongly-typed data models shared across all ZEROGATE Task 01 modules."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp."""
    return datetime.now(timezone.utc).isoformat()


class TrustClassification(str, Enum):
    """Application inventory trust categories.

    Note: UNKNOWN never implies malicious; classification is multi-factor and
    never relies solely on name, path, or signature alone.
    """

    KNOWN_SYSTEM = "known_system"
    KNOWN_THIRD_PARTY = "known_third_party"
    VERIFIED = "verified"
    UNKNOWN = "unknown"
    REQUIRES_INVESTIGATION = "requires_investigation"


class EventType(str, Enum):
    """Supported process, background activity, and persistence event types."""

    PROCESS_CREATE = "process_create"
    PROCESS_EXIT = "process_exit"
    SERVICE_NEW = "service_new"
    SERVICE_STATE_CHANGE = "service_state_change"
    STARTUP_CHANGE = "startup_change"
    INTERPRETER_ACTIVITY = "interpreter_activity"
    UNUSUAL_PARENT = "unusual_parent"
    FILE_ACCESS = "file_access"
    LIBRARY_LOAD = "library_load"
    NETWORK_CONNECTION = "network_connection"
    PRIVILEGE_CHANGE = "privilege_change"


class SensorState(str, Enum):
    """Operational state of an individual telemetry sensor."""

    ACTIVE = "active"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    STOPPED = "stopped"


class AlertSeverity(str, Enum):
    """Alert severity levels for suspicious or noteworthy observations."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass
class ProcessRecord:
    """Normalized representation of a running process."""

    pid: int
    ppid: int
    name: str
    exe_path: Optional[str] = None
    sha256: Optional[str] = None
    username: Optional[str] = None
    privilege_level: str = "unknown"
    start_time: Optional[str] = None
    cmdline: List[str] = field(default_factory=list)
    cmdline_redacted: bool = False
    signature_info: Optional[str] = None
    ownership: Optional[str] = None
    parent_name: Optional[str] = None
    creation_source: str = "direct"
    is_background: bool = False
    has_visible_ui: Optional[bool] = None
    is_interpreter: bool = False
    children_pids: List[int] = field(default_factory=list)
    network_connections: List[Dict[str, Any]] = field(default_factory=list)
    loaded_libraries_count: int = 0
    classification: TrustClassification = TrustClassification.UNKNOWN
    investigation_reasons: List[str] = field(default_factory=list)
    access_error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["classification"] = self.classification.value
        return data


@dataclass
class StartupEntry:
    """Normalized startup application or scheduled job entry."""

    entry_id: str
    name: str
    command: str
    source_type: str  # xdg_autostart, systemd_unit, cron, systemd_timer, shell_profile, registry_run, startup_folder, scheduled_task
    location: str
    enabled: bool = True
    user: Optional[str] = None
    exe_path: Optional[str] = None
    sha256: Optional[str] = None
    last_seen: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ServiceRecord:
    """Normalized system service or background daemon."""

    service_id: str
    name: str
    display_name: str
    status: str
    startup_type: str = "unknown"
    pid: Optional[int] = None
    exe_path: Optional[str] = None
    username: Optional[str] = None
    source: str = "os_service_manager"
    is_new: bool = False
    last_seen: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ProcessEvent:
    """Event-driven telemetry record for process or background activity."""

    event_id: str
    timestamp: str
    event_type: EventType
    pid: Optional[int] = None
    ppid: Optional[int] = None
    process_name: Optional[str] = None
    parent_name: Optional[str] = None
    exe_path: Optional[str] = None
    source_collector: str = "unknown"
    summary: str = ""
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["event_type"] = self.event_type.value
        return data


@dataclass
class InventoryEntry:
    """Aggregated application inventory record keyed by executable identity."""

    app_key: str
    name: str
    exe_path: Optional[str]
    sha256: Optional[str]
    classification: TrustClassification
    first_seen: str
    last_seen: str
    seen_count: int = 1
    active_pids: List[int] = field(default_factory=list)
    signature_info: Optional[str] = None
    ownership: Optional[str] = None
    reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["classification"] = self.classification.value
        return data


@dataclass
class SensorHealth:
    """Health status of a single monitoring sensor or collector."""

    sensor_name: str
    state: SensorState
    mechanism: str
    last_heartbeat: str = field(default_factory=utc_now_iso)
    events_collected: int = 0
    error_count: int = 0
    last_error: Optional[str] = None
    limitations: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["state"] = self.state.value
        return data


@dataclass
class MonitoringGap:
    """Explicit record of a telemetry blind spot or monitoring interruption."""

    gap_id: str
    sensor_name: str
    started_at: str
    reason: str
    ended_at: Optional[str] = None
    active: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AlertRecord:
    """Alert generated from suspicious or unusual process/persistence activity."""

    alert_id: str
    timestamp: str
    severity: AlertSeverity
    title: str
    description: str
    pid: Optional[int] = None
    process_name: Optional[str] = None
    event_type: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data
