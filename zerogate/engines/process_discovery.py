"""1. Process Discovery Engine.

Enumerates running processes, enriches them with OS metadata, computes cached
SHA-256 hashes, applies privacy redaction to command lines, and reconstructs
parent-child process trees and creation sources.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set

import psutil

from zerogate.adapters.base import PlatformAdapter
from zerogate.core.config import MonitorConfig
from zerogate.core.models import ProcessRecord
from zerogate.core.privacy import FileHashCache, redact_cmdline


class ProcessDiscoveryEngine:
    """Discovers running processes and builds parent-child relationship graphs."""

    def __init__(self, adapter: PlatformAdapter, config: MonitorConfig) -> None:
        self._adapter = adapter
        self._config = config
        self._hash_cache = FileHashCache()
        self._interpreter_names: Set[str] = {i.lower() for i in config.interpreters}

    def discover_processes(self) -> Dict[int, ProcessRecord]:
        """Scan all running processes safely and return {pid: ProcessRecord}."""
        records: Dict[int, ProcessRecord] = {}
        children_map: Dict[int, List[int]] = {}

        # Batch network connections once per scan for efficiency and safety
        conns_by_pid: Dict[int, List[Dict[str, object]]] = {}
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.pid is None:
                    continue
                conns_by_pid.setdefault(conn.pid, []).append(
                    {
                        "family": str(conn.family),
                        "laddr": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else None,
                        "raddr": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None,
                        "status": conn.status,
                    }
                )
        except (psutil.AccessDenied, OSError, RuntimeError):
            pass

        attrs = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]
        for proc in psutil.process_iter(attrs):
            try:
                info = proc.info
                pid = int(info["pid"])
                ppid = int(info.get("ppid") or 0)
                name = info.get("name") or f"pid-{pid}"
                exe_path = info.get("exe")
                raw_cmdline = info.get("cmdline") or []
                cmdline, was_redacted = redact_cmdline([str(x) for x in raw_cmdline])

                ctime = info.get("create_time")
                start_time = (
                    datetime.fromtimestamp(ctime, tz=timezone.utc).isoformat()
                    if ctime
                    else None
                )

                sha256 = (
                    self._hash_cache.get_sha256(exe_path)
                    if self._config.enable_hashing and exe_path
                    else None
                )

                os_meta = self._adapter.enrich_process(pid, exe_path)

                net_conns = conns_by_pid.get(pid, [])

                exe_stem = Path(exe_path).name.lower() if exe_path else name.lower()
                is_interpreter = (
                    name.lower() in self._interpreter_names
                    or exe_stem in self._interpreter_names
                )

                is_background = os_meta.get("is_background")
                if is_background is None:
                    is_background = os_meta.get("has_visible_ui") is False

                records[pid] = ProcessRecord(
                    pid=pid,
                    ppid=ppid,
                    name=name,
                    exe_path=exe_path,
                    sha256=sha256,
                    username=info.get("username"),
                    privilege_level=os_meta.get("privilege_level", "unknown"),
                    start_time=start_time,
                    cmdline=cmdline,
                    cmdline_redacted=was_redacted,
                    signature_info=os_meta.get("signature_info"),
                    ownership=os_meta.get("ownership"),
                    is_background=bool(is_background),
                    has_visible_ui=os_meta.get("has_visible_ui"),
                    is_interpreter=is_interpreter,
                    network_connections=net_conns,
                    loaded_libraries_count=int(os_meta.get("loaded_libraries_count") or 0),
                )
                children_map.setdefault(ppid, []).append(pid)
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except psutil.AccessDenied as exc:
                pid_val = getattr(proc, "pid", -1)
                records[pid_val] = ProcessRecord(
                    pid=pid_val,
                    ppid=0,
                    name=f"pid-{pid_val}",
                    access_error=f"AccessDenied: {exc}",
                )

        # Second pass: resolve parent names, children lists, and creation source
        for pid, rec in records.items():
            rec.children_pids = sorted(children_map.get(pid, []))
            parent = records.get(rec.ppid)
            if parent:
                rec.parent_name = parent.name
                if parent.is_interpreter:
                    rec.creation_source = f"interpreter:{parent.name}"
                elif rec.ppid == 1:
                    rec.creation_source = "init_or_service_manager"
                else:
                    rec.creation_source = f"spawned_by:{parent.name}"
            elif rec.ppid == 0:
                rec.creation_source = "kernel_or_system"
            else:
                rec.creation_source = f"ppid:{rec.ppid}"

        return records

    def is_interpreter_name(self, name: Optional[str]) -> bool:
        if not name:
            return False
        return name.lower() in self._interpreter_names
