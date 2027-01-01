"""3. Background Service Discovery Engine.

Discovers system services and background daemons and detects newly registered
services or service state transitions.
"""

from __future__ import annotations

import uuid
from typing import Dict, List, Tuple

from zerogate.adapters.base import PlatformAdapter
from zerogate.core.models import EventType, ProcessEvent, ServiceRecord, utc_now_iso


class BackgroundServiceDiscoveryEngine:
    """Discovers background services/daemons and emits events on new or changed services."""

    def __init__(self, adapter: PlatformAdapter) -> None:
        self._adapter = adapter
        self._baseline: Dict[str, ServiceRecord] = {}
        self._initialized = False

    def scan(self) -> Tuple[List[ServiceRecord], List[ProcessEvent]]:
        discovered = self._adapter.discover_services()
        current: Dict[str, ServiceRecord] = {svc.service_id: svc for svc in discovered}
        events: List[ProcessEvent] = []

        if self._initialized:
            for sid, svc in current.items():
                prev = self._baseline.get(sid)
                if prev is None:
                    svc.is_new = True
                    events.append(
                        ProcessEvent(
                            event_id=str(uuid.uuid4()),
                            timestamp=utc_now_iso(),
                            event_type=EventType.SERVICE_NEW,
                            pid=svc.pid,
                            process_name=svc.name,
                            exe_path=svc.exe_path,
                            source_collector="service_discovery",
                            summary=f"New background service detected: {svc.name} ({svc.status})",
                            details={"source": svc.source, "startup_type": svc.startup_type},
                        )
                    )
                elif prev.status != svc.status:
                    events.append(
                        ProcessEvent(
                            event_id=str(uuid.uuid4()),
                            timestamp=utc_now_iso(),
                            event_type=EventType.SERVICE_STATE_CHANGE,
                            pid=svc.pid,
                            process_name=svc.name,
                            exe_path=svc.exe_path,
                            source_collector="service_discovery",
                            summary=f"Service state changed: {svc.name} ({prev.status} -> {svc.status})",
                            details={"old_status": prev.status, "new_status": svc.status},
                        )
                    )

        self._baseline = current
        self._initialized = True
        return list(current.values()), events
