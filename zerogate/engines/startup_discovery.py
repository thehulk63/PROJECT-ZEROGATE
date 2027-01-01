"""2. Startup Application Discovery Engine.

Discovers startup applications, scheduled tasks, cron jobs, and persistence
entries, and detects additions, removals, or command modifications.
"""

from __future__ import annotations

import uuid
from typing import Dict, List, Tuple

from zerogate.adapters.base import PlatformAdapter
from zerogate.core.models import EventType, ProcessEvent, StartupEntry, utc_now_iso
from zerogate.core.privacy import FileHashCache


class StartupDiscoveryEngine:
    """Discovers startup persistence entries and tracks configuration changes."""

    def __init__(self, adapter: PlatformAdapter, enable_hashing: bool = True) -> None:
        self._adapter = adapter
        self._enable_hashing = enable_hashing
        self._hash_cache = FileHashCache()
        self._baseline: Dict[str, StartupEntry] = {}
        self._initialized = False

    def scan(self) -> Tuple[List[StartupEntry], List[ProcessEvent]]:
        """Discover current startup entries and emit events for any changes."""
        discovered = self._adapter.discover_startup_entries()
        current: Dict[str, StartupEntry] = {}
        for entry in discovered:
            if self._enable_hashing and entry.exe_path and not entry.sha256:
                entry.sha256 = self._hash_cache.get_sha256(entry.exe_path)
            current[entry.entry_id] = entry

        events: List[ProcessEvent] = []
        if self._initialized:
            for eid, entry in current.items():
                prev = self._baseline.get(eid)
                if prev is None:
                    events.append(
                        ProcessEvent(
                            event_id=str(uuid.uuid4()),
                            timestamp=utc_now_iso(),
                            event_type=EventType.STARTUP_CHANGE,
                            process_name=entry.name,
                            exe_path=entry.exe_path,
                            source_collector="startup_discovery",
                            summary=f"New startup entry detected: {entry.name} ({entry.source_type})",
                            details={"action": "added", "location": entry.location, "command": entry.command},
                        )
                    )
                elif prev.command != entry.command or prev.enabled != entry.enabled:
                    events.append(
                        ProcessEvent(
                            event_id=str(uuid.uuid4()),
                            timestamp=utc_now_iso(),
                            event_type=EventType.STARTUP_CHANGE,
                            process_name=entry.name,
                            exe_path=entry.exe_path,
                            source_collector="startup_discovery",
                            summary=f"Startup entry modified: {entry.name} ({entry.source_type})",
                            details={
                                "action": "modified",
                                "location": entry.location,
                                "old_command": prev.command,
                                "new_command": entry.command,
                            },
                        )
                    )

            for eid, prev in self._baseline.items():
                if eid not in current:
                    events.append(
                        ProcessEvent(
                            event_id=str(uuid.uuid4()),
                            timestamp=utc_now_iso(),
                            event_type=EventType.STARTUP_CHANGE,
                            process_name=prev.name,
                            exe_path=prev.exe_path,
                            source_collector="startup_discovery",
                            summary=f"Startup entry removed: {prev.name} ({prev.source_type})",
                            details={"action": "removed", "location": prev.location},
                        )
                    )

        self._baseline = current
        self._initialized = True
        return list(current.values()), events
