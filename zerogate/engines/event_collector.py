"""4. Live Process Event Collector.

Combines:
- Native OS kernel/audit/fanotify collectors (when supported and permitted)
- Filesystem persistence watchers via watchdog (inotify on Linux, ReadDirectoryChangesW on Windows)
- Low-overhead process delta observer for cross-platform process creation/exit,
  parent-child lineage, interpreter activity, and unusual parent-child launches.
"""

from __future__ import annotations

import threading
import uuid
from typing import Callable, Dict, List, Optional, Set, Tuple

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from zerogate.adapters.base import NativeEventCollector, PlatformAdapter
from zerogate.core.config import MonitorConfig
from zerogate.core.models import (
    EventType,
    ProcessEvent,
    ProcessRecord,
    SensorHealth,
    SensorState,
    utc_now_iso,
)

# Parent -> suspicious child pairs (e.g., document readers / browsers spawning shells)
UNUSUAL_PARENT_CHILDREN: Dict[str, Set[str]] = {
    "winword.exe": {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "bash.exe"},
    "excel.exe": {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe"},
    "powerpnt.exe": {"cmd.exe", "powershell.exe", "pwsh.exe"},
    "acrobat.exe": {"cmd.exe", "powershell.exe", "bash", "sh"},
    "libreoffice": {"bash", "sh", "python", "python3", "curl", "wget"},
    "soffice.bin": {"bash", "sh", "python", "python3", "curl", "wget"},
    "nginx": {"bash", "sh", "python", "python3", "nc", "ncat"},
    "apache2": {"bash", "sh", "python", "python3", "nc", "ncat"},
    "httpd": {"bash", "sh", "python", "python3", "nc", "ncat"},
}


class _PersistenceWatchHandler(FileSystemEventHandler):
    """Forwards filesystem modifications in startup/service paths as ProcessEvents."""

    def __init__(self, emit: Callable[[ProcessEvent], None]) -> None:
        self._emit = emit

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._emit(
            ProcessEvent(
                event_id=str(uuid.uuid4()),
                timestamp=utc_now_iso(),
                event_type=EventType.STARTUP_CHANGE,
                exe_path=event.src_path,
                source_collector="filesystem_persistence_watcher",
                summary=f"Persistence path {event.event_type}: {event.src_path}",
                details={"fs_event": event.event_type, "src_path": event.src_path},
            )
        )


class LiveProcessEventCollector:
    """Orchestrates native OS event collectors, FS watchers, and process state deltas."""

    def __init__(self, adapter: PlatformAdapter, config: MonitorConfig) -> None:
        self._adapter = adapter
        self._config = config
        self._native_collectors: List[NativeEventCollector] = []
        self._observer: Optional[Observer] = None
        self._fs_health = SensorHealth(
            sensor_name="filesystem_persistence_watcher",
            state=SensorState.STOPPED,
            mechanism="watchdog (inotify / ReadDirectoryChangesW)",
        )
        self._delta_health = SensorHealth(
            sensor_name="process_delta_collector",
            state=SensorState.STOPPED,
            mechanism="psutil process snapshot diff",
        )
        self._previous_procs: Dict[int, ProcessRecord] = {}
        self._initialized = False
        self._lock = threading.Lock()
        self._emit_callback: Optional[Callable[[ProcessEvent], None]] = None

    def start(self, emit_event: Callable[[ProcessEvent], None]) -> List[SensorHealth]:
        self._emit_callback = emit_event
        healths: List[SensorHealth] = []

        # 1. Start native OS collectors (e.g. Linux Netlink, Auditd, fanotify)
        if self._config.enable_native_linux_collectors:
            self._native_collectors = self._adapter.create_native_collectors()
            for col in self._native_collectors:
                healths.append(col.start(emit_event))

        # 2. Start filesystem persistence watcher
        if self._config.enable_filesystem_watchers:
            watch_paths = self._adapter.get_persistence_watch_paths()
            if watch_paths:
                try:
                    obs = Observer()
                    handler = _PersistenceWatchHandler(emit_event)
                    for path in watch_paths:
                        obs.schedule(handler, path, recursive=False)
                    obs.start()
                    self._observer = obs
                    self._fs_health.state = SensorState.ACTIVE
                    self._fs_health.last_heartbeat = utc_now_iso()
                    self._fs_health.last_error = None
                except Exception as exc:
                    self._fs_health.state = SensorState.UNAVAILABLE
                    self._fs_health.last_error = str(exc)
            else:
                self._fs_health.state = SensorState.UNAVAILABLE
                self._fs_health.last_error = "No accessible persistence directories found to watch"
            healths.append(self._fs_health)

        # 3. Activate process delta collector
        self._delta_health.state = SensorState.ACTIVE
        self._delta_health.last_heartbeat = utc_now_iso()
        healths.append(self._delta_health)
        return healths

    def stop(self) -> None:
        for col in self._native_collectors:
            col.stop()
        if self._observer is not None:
            try:
                self._observer.stop()
                self._observer.join(timeout=2.0)
            except Exception:
                pass
            self._observer = None
        self._fs_health.state = SensorState.STOPPED
        self._delta_health.state = SensorState.STOPPED

    def process_snapshot(
        self, current_procs: Dict[int, ProcessRecord]
    ) -> Tuple[List[ProcessEvent], Set[int]]:
        """Diff current vs previous process map and emit creation/exit/anomaly events.

        Returns (events, newly_created_pids).
        """
        events: List[ProcessEvent] = []
        new_pids: Set[int] = set()

        with self._lock:
            self._delta_health.last_heartbeat = utc_now_iso()
            if not self._initialized:
                self._previous_procs = dict(current_procs)
                self._initialized = True
                return events, new_pids

            # Newly created processes
            for pid, rec in current_procs.items():
                if pid not in self._previous_procs:
                    new_pids.add(pid)
                    self._delta_health.events_collected += 1
                    events.append(
                        ProcessEvent(
                            event_id=str(uuid.uuid4()),
                            timestamp=utc_now_iso(),
                            event_type=EventType.PROCESS_CREATE,
                            pid=pid,
                            ppid=rec.ppid,
                            process_name=rec.name,
                            parent_name=rec.parent_name,
                            exe_path=rec.exe_path,
                            source_collector="process_delta_collector",
                            summary=f"Process started: {rec.name} (PID {pid}, PPID {rec.ppid} [{rec.parent_name or 'unknown'}])",
                            details={
                                "creation_source": rec.creation_source,
                                "is_background": rec.is_background,
                                "privilege_level": rec.privilege_level,
                            },
                        )
                    )

                    if rec.is_interpreter:
                        events.append(
                            ProcessEvent(
                                event_id=str(uuid.uuid4()),
                                timestamp=utc_now_iso(),
                                event_type=EventType.INTERPRETER_ACTIVITY,
                                pid=pid,
                                ppid=rec.ppid,
                                process_name=rec.name,
                                parent_name=rec.parent_name,
                                exe_path=rec.exe_path,
                                source_collector="process_delta_collector",
                                summary=f"Interpreter launched: {rec.name} (PID {pid}) by {rec.parent_name or rec.ppid}",
                                details={"cmdline": rec.cmdline[:6]},
                            )
                        )

                    parent_lower = (rec.parent_name or "").lower()
                    child_lower = rec.name.lower()
                    if parent_lower in UNUSUAL_PARENT_CHILDREN and child_lower in UNUSUAL_PARENT_CHILDREN[parent_lower]:
                        events.append(
                            ProcessEvent(
                                event_id=str(uuid.uuid4()),
                                timestamp=utc_now_iso(),
                                event_type=EventType.UNUSUAL_PARENT,
                                pid=pid,
                                ppid=rec.ppid,
                                process_name=rec.name,
                                parent_name=rec.parent_name,
                                exe_path=rec.exe_path,
                                source_collector="process_delta_collector",
                                summary=f"Unusual parent-child launch: {rec.parent_name} -> {rec.name} (PID {pid})",
                                details={"cmdline": rec.cmdline[:6]},
                            )
                        )

            # Terminated processes
            for pid, prev in self._previous_procs.items():
                if pid not in current_procs:
                    self._delta_health.events_collected += 1
                    events.append(
                        ProcessEvent(
                            event_id=str(uuid.uuid4()),
                            timestamp=utc_now_iso(),
                            event_type=EventType.PROCESS_EXIT,
                            pid=pid,
                            ppid=prev.ppid,
                            process_name=prev.name,
                            parent_name=prev.parent_name,
                            exe_path=prev.exe_path,
                            source_collector="process_delta_collector",
                            summary=f"Process terminated: {prev.name} (PID {pid})",
                        )
                    )

            self._previous_procs = dict(current_procs)

        return events, new_pids

    def sensor_healths(self) -> List[SensorHealth]:
        healths = [col.health() for col in self._native_collectors]
        if self._config.enable_filesystem_watchers:
            healths.append(self._fs_health)
        healths.append(self._delta_health)
        return healths
