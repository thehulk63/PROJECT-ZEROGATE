"""Platform adapter interfaces for cross-OS ZEROGATE telemetry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Callable, Dict, List, Optional, Tuple

from zerogate.core.models import (
    ProcessEvent,
    SensorHealth,
    ServiceRecord,
    StartupEntry,
)


class NativeEventCollector(ABC):
    """Interface for an OS-specific event-driven telemetry collector."""

    name: str
    mechanism: str

    @abstractmethod
    def start(self, emit_event: Callable[[ProcessEvent], None]) -> SensorHealth:
        """Start collecting events and return initial sensor health."""

    @abstractmethod
    def stop(self) -> None:
        """Stop collecting events cleanly."""

    @abstractmethod
    def health(self) -> SensorHealth:
        """Return current sensor health."""


class PlatformAdapter(ABC):
    """Abstract OS adapter so Linux, Windows, and macOS backends share one contract."""

    platform_name: str

    @abstractmethod
    def enrich_process(self, pid: int, exe_path: Optional[str]) -> Dict[str, Any]:
        """Return OS-specific process metadata:
        - privilege_level: str
        - has_visible_ui: Optional[bool]
        - is_background: Optional[bool]
        - signature_info: Optional[str]
        - ownership: Optional[str]
        - loaded_libraries_count: int
        """

    @abstractmethod
    def inspect_binary(self, exe_path: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
        """Return (signature_info, ownership) for an executable without running it."""

    @abstractmethod
    def discover_startup_entries(self) -> List[StartupEntry]:
        """Discover startup applications, scheduled tasks, and persistence entries."""

    @abstractmethod
    def discover_services(self) -> List[ServiceRecord]:
        """Discover system services and background daemons."""

    @abstractmethod
    def get_persistence_watch_paths(self) -> List[str]:
        """Return OS-specific directories to watch for startup/service modifications."""

    @abstractmethod
    def create_native_collectors(self) -> List[NativeEventCollector]:
        """Instantiate native OS event collectors for this platform."""
