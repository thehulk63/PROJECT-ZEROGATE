"""Main orchestrator coordinating all 7 ZEROGATE Task 01 engines."""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Set

from zerogate.adapters import get_platform_adapter
from zerogate.adapters.base import PlatformAdapter
from zerogate.core.config import MonitorConfig
from zerogate.core.models import (
    AlertRecord,
    AlertSeverity,
    EventType,
    ProcessEvent,
    ProcessRecord,
    ServiceRecord,
    StartupEntry,
    TrustClassification,
    utc_now_iso,
)
from zerogate.core.privacy import secure_write_json
from zerogate.engines.event_collector import LiveProcessEventCollector
from zerogate.engines.health_manager import MonitoringHealthManager
from zerogate.engines.inventory_manager import ApplicationInventoryManager
from zerogate.engines.process_discovery import ProcessDiscoveryEngine
from zerogate.engines.service_discovery import BackgroundServiceDiscoveryEngine
from zerogate.engines.startup_discovery import StartupDiscoveryEngine


class ZeroGateMonitor:
    """Coordinates discovery, live event collection, inventory, health, and alerts."""

    def __init__(
        self,
        config: Optional[MonitorConfig] = None,
        adapter: Optional[PlatformAdapter] = None,
    ) -> None:
        self.config = config or MonitorConfig()
        self.adapter = adapter or get_platform_adapter()

        self.process_engine = ProcessDiscoveryEngine(self.adapter, self.config)
        self.startup_engine = StartupDiscoveryEngine(self.adapter, self.config.enable_hashing)
        self.service_engine = BackgroundServiceDiscoveryEngine(self.adapter)
        self.event_collector = LiveProcessEventCollector(self.adapter, self.config)
        self.inventory_manager = ApplicationInventoryManager()
        self.health_manager = MonitoringHealthManager()

        self._lock = threading.RLock()
        self._processes: Dict[int, ProcessRecord] = {}
        self._new_pids: Set[int] = set()
        self._startup_entries: List[StartupEntry] = []
        self._services: List[ServiceRecord] = []
        self._events: Deque[ProcessEvent] = deque(maxlen=self.config.max_events_retained)
        self._alerts: Deque[AlertRecord] = deque(maxlen=self.config.max_alerts_retained)
        self._alerted_keys: Set[str] = set()

        self._stop_event = threading.Event()
        self._threads: List[threading.Thread] = []
        self._running = False

    def start(self) -> None:
        """Start monitoring service and perform initial baseline scan."""
        if self._running:
            return
        self._stop_event.clear()
        self._running = True

        sensor_healths = self.event_collector.start(self._on_external_event)
        self.health_manager.update_sensors(sensor_healths)

        # Initial synchronous baseline so dashboard is immediately populated
        self.run_process_cycle()
        self.run_startup_and_service_cycle()

        t_proc = threading.Thread(target=self._process_loop, name="zerogate-proc-loop", daemon=True)
        t_slow = threading.Thread(target=self._slow_loop, name="zerogate-slow-loop", daemon=True)
        self._threads = [t_proc, t_slow]
        for t in self._threads:
            t.start()

    def stop(self) -> None:
        """Stop all monitoring threads and collectors cleanly."""
        self._stop_event.set()
        self._running = False
        self.event_collector.stop()
        for t in self._threads:
            t.join(timeout=2.0)
        self._threads = []
        self.health_manager.update_sensors(self.event_collector.sensor_healths())
        self.persist_state()

    def run_process_cycle(self) -> None:
        """Run one process discovery + delta event + inventory classification cycle."""
        try:
            procs = self.process_engine.discover_processes()
            events, new_pids = self.event_collector.process_snapshot(procs)
            self.inventory_manager.update_from_processes(procs)

            with self._lock:
                self._processes = procs
                if new_pids:
                    self._new_pids.update(new_pids)
                for ev in events:
                    self._events.appendleft(ev)
                    self._evaluate_event_for_alert(ev)
                for proc in procs.values():
                    if proc.classification == TrustClassification.REQUIRES_INVESTIGATION:
                        self._raise_process_investigation_alert(proc)

            self.health_manager.update_sensors(self.event_collector.sensor_healths())
        except Exception as exc:
            self.health_manager.record_interruption(
                "process_delta_collector", f"Process cycle error: {exc}"
            )

    def run_startup_and_service_cycle(self) -> None:
        """Run one startup & background service discovery cycle."""
        try:
            startups, startup_events = self.startup_engine.scan()
            services, service_events = self.service_engine.scan()
            with self._lock:
                self._startup_entries = startups
                self._services = services
                for ev in startup_events + service_events:
                    self._events.appendleft(ev)
                    self._evaluate_event_for_alert(ev)
        except Exception as exc:
            self.health_manager.record_interruption(
                "startup_service_scanner", f"Startup/service scan error: {exc}"
            )

    def _process_loop(self) -> None:
        backoff = self.config.event_poll_interval_sec
        while not self._stop_event.wait(self.config.event_poll_interval_sec):
            try:
                self.run_process_cycle()
                backoff = self.config.event_poll_interval_sec
            except Exception as exc:
                self.health_manager.record_interruption("process_loop", str(exc))
                time.sleep(min(backoff, 10.0))
                backoff *= 2

    def _slow_loop(self) -> None:
        while not self._stop_event.wait(self.config.startup_scan_interval_sec):
            self.run_startup_and_service_cycle()
            self.persist_state()

    def _on_external_event(self, event: ProcessEvent) -> None:
        with self._lock:
            self._events.appendleft(event)
            self._evaluate_event_for_alert(event)

    def _evaluate_event_for_alert(self, ev: ProcessEvent) -> None:
        if ev.event_type == EventType.UNUSUAL_PARENT:
            self._alerts.appendleft(
                AlertRecord(
                    alert_id=str(uuid.uuid4()),
                    timestamp=ev.timestamp,
                    severity=AlertSeverity.HIGH,
                    title="Unusual Parent-Child Process Launch",
                    description=ev.summary,
                    pid=ev.pid,
                    process_name=ev.process_name,
                    event_type=ev.event_type.value,
                    evidence=ev.details,
                )
            )
        elif ev.event_type == EventType.STARTUP_CHANGE:
            self._alerts.appendleft(
                AlertRecord(
                    alert_id=str(uuid.uuid4()),
                    timestamp=ev.timestamp,
                    severity=AlertSeverity.MEDIUM,
                    title="Startup / Persistence Configuration Modified",
                    description=ev.summary,
                    pid=ev.pid,
                    process_name=ev.process_name,
                    event_type=ev.event_type.value,
                    evidence=ev.details,
                )
            )
        elif ev.event_type == EventType.SERVICE_NEW:
            self._alerts.appendleft(
                AlertRecord(
                    alert_id=str(uuid.uuid4()),
                    timestamp=ev.timestamp,
                    severity=AlertSeverity.MEDIUM,
                    title="New Background Service Detected",
                    description=ev.summary,
                    pid=ev.pid,
                    process_name=ev.process_name,
                    event_type=ev.event_type.value,
                    evidence=ev.details,
                )
            )
        elif ev.event_type == EventType.INTERPRETER_ACTIVITY:
            self._alerts.appendleft(
                AlertRecord(
                    alert_id=str(uuid.uuid4()),
                    timestamp=ev.timestamp,
                    severity=AlertSeverity.LOW,
                    title="Command-Line Interpreter Activity",
                    description=ev.summary,
                    pid=ev.pid,
                    process_name=ev.process_name,
                    event_type=ev.event_type.value,
                    evidence=ev.details,
                )
            )

    def _raise_process_investigation_alert(self, proc: ProcessRecord) -> None:
        key = f"inv:{proc.pid}:{proc.start_time}"
        if key in self._alerted_keys:
            return
        self._alerted_keys.add(key)
        self._alerts.appendleft(
            AlertRecord(
                alert_id=str(uuid.uuid4()),
                timestamp=utc_now_iso(),
                severity=AlertSeverity.HIGH,
                title=f"Process Requires Investigation: {proc.name}",
                description="; ".join(proc.investigation_reasons),
                pid=proc.pid,
                process_name=proc.name,
                event_type="classification",
                evidence={"exe_path": proc.exe_path, "sha256": proc.sha256},
            )
        )

    def get_process(self, pid: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            proc = self._processes.get(pid)
            return proc.to_dict() if proc else None

    def get_snapshot(self) -> Dict[str, Any]:
        """Return a complete dashboard-ready snapshot."""
        with self._lock:
            procs = list(self._processes.values())
            background_procs = [p for p in procs if p.is_background]
            unknown_procs = [p for p in procs if p.classification == TrustClassification.UNKNOWN]
            investigation_procs = [
                p for p in procs if p.classification == TrustClassification.REQUIRES_INVESTIGATION
            ]
            health = self.health_manager.get_overall_status()

            return {
                "platform": self.adapter.platform_name,
                "generated_at": utc_now_iso(),
                "summary": {
                    "total_running_processes": len(procs),
                    "background_processes": len(background_procs),
                    "startup_applications": len(self._startup_entries),
                    "background_services": len(self._services),
                    "newly_detected_processes": len(self._new_pids),
                    "unknown_applications": len(unknown_procs),
                    "requires_investigation": len(investigation_procs),
                    "monitoring_status": health["status"],
                    "active_gaps_count": health["active_gaps_count"],
                },
                "health": health,
                "processes": [p.to_dict() for p in sorted(procs, key=lambda x: x.pid)],
                "newly_detected_pids": sorted(self._new_pids),
                "startup_applications": [s.to_dict() for s in self._startup_entries],
                "services": [s.to_dict() for s in self._services],
                "recent_events": [e.to_dict() for e in list(self._events)[:100]],
                "alerts": [a.to_dict() for a in list(self._alerts)[:100]],
                "inventory": [i.to_dict() for i in self.inventory_manager.get_inventory()],
            }

    def persist_state(self) -> None:
        """Persist latest snapshot securely to disk with restricted permissions."""
        try:
            snapshot = self.get_snapshot()
            secure_write_json(self.config.data_dir / "latest_snapshot.json", snapshot)
        except OSError:
            pass
