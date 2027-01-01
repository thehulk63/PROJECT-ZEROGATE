"""Windows platform adapter for PROJECT ZEROGATE.

Enables live execution and testing on Windows development hosts while preserving
the exact PlatformAdapter contract designed for Linux-first deployment.
"""

from __future__ import annotations

import csv
import io
import os
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import psutil

from zerogate.adapters.base import NativeEventCollector, PlatformAdapter
from zerogate.core.models import ServiceRecord, StartupEntry

try:
    import winreg
except ImportError:  # pragma: no cover - non-Windows
    winreg = None  # type: ignore

try:
    import pefile
except ImportError:  # pragma: no cover
    pefile = None  # type: ignore


class WindowsAdapter(PlatformAdapter):
    """Windows adapter using psutil, winreg, PE inspection, and Service Control Manager."""

    platform_name = "windows"

    def __init__(self) -> None:
        self._pe_cache: Dict[str, Optional[str]] = {}

    def enrich_process(self, pid: int, exe_path: Optional[str]) -> Dict[str, Any]:
        sig_info, ownership = self.inspect_binary(exe_path)
        privilege = "standard_user"
        is_background: Optional[bool] = None
        has_visible_ui: Optional[bool] = None
        loaded_libs = 0

        try:
            proc = psutil.Process(pid)
            username = (proc.username() or "").upper()
            if any(s in username for s in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE")):
                privilege = "system_service"
                is_background = True
                has_visible_ui = False
            elif proc.session_id() == 0:  # type: ignore[attr-defined]
                is_background = True
                has_visible_ui = False
        except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError):
            pass

        if exe_path:
            lower = exe_path.lower()
            if "\\windows\\system32\\" in lower and privilege == "standard_user":
                is_background = True if is_background is None else is_background

        try:
            proc = psutil.Process(pid)
            loaded_libs = len(proc.memory_maps())
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            loaded_libs = 0

        return {
            "privilege_level": privilege,
            "has_visible_ui": has_visible_ui,
            "is_background": is_background,
            "signature_info": sig_info,
            "ownership": ownership,
            "loaded_libraries_count": loaded_libs,
        }

    def inspect_binary(self, exe_path: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
        if not exe_path or not os.path.isfile(exe_path):
            return None, None

        ownership = "local_file"
        if exe_path in self._pe_cache:
            return self._pe_cache[exe_path], ownership

        sig_info: Optional[str] = None
        if pefile is not None:
            try:
                pe = pefile.PE(exe_path, fast_load=True)
                sec_dir_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
                has_cert = (
                    len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > sec_dir_idx
                    and pe.OPTIONAL_HEADER.DATA_DIRECTORY[sec_dir_idx].VirtualAddress != 0
                )
                sig_info = "pe_authenticode_present" if has_cert else "pe_unsigned"
                pe.close()
            except Exception:
                sig_info = None

        self._pe_cache[exe_path] = sig_info
        return sig_info, ownership

    def discover_startup_entries(self) -> List[StartupEntry]:
        entries: List[StartupEntry] = []

        # 1. Registry Run / RunOnce keys
        if winreg is not None:
            reg_locations = [
                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU_Run"),
                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU_RunOnce"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM_Run"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM_RunOnce"),
            ]
            for hive, subkey, label in reg_locations:
                try:
                    with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                        idx = 0
                        while True:
                            try:
                                name, val, _ = winreg.EnumValue(key, idx)
                                cmd = str(val)
                                exe = cmd.strip('"').split('"')[0] if cmd.startswith('"') else cmd.split()[0]
                                entries.append(
                                    StartupEntry(
                                        entry_id=f"reg:{label}:{name}",
                                        name=name,
                                        command=cmd,
                                        source_type="registry_run",
                                        location=label,
                                        enabled=True,
                                        exe_path=exe,
                                    )
                                )
                                idx += 1
                            except OSError:
                                break
                except OSError:
                    continue

        # 2. Startup folders
        startup_dirs = [
            Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
            Path(os.environ.get("PROGRAMDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
        ]
        for sdir in startup_dirs:
            try:
                if sdir.is_dir():
                    for item in sorted(sdir.iterdir()):
                        if item.name.lower() == "desktop.ini":
                            continue
                        entries.append(
                            StartupEntry(
                                entry_id=f"startup_folder:{item}",
                                name=item.stem,
                                command=str(item),
                                source_type="startup_folder",
                                location=str(sdir),
                                enabled=True,
                                exe_path=str(item),
                            )
                        )
            except (OSError, PermissionError):
                continue

        # 3. Scheduled Tasks (read-only)
        try:
            proc = subprocess.run(
                ["schtasks", "/query", "/fo", "CSV", "/nh"],
                capture_output=True,
                text=True,
                timeout=4.0,
            )
            if proc.returncode == 0 and proc.stdout:
                reader = csv.reader(io.StringIO(proc.stdout))
                for row in reader:
                    if len(row) >= 3 and row[0].startswith("\\"):
                        task_name, _next_run, status = row[0], row[1], row[2]
                        if "\\Microsoft\\Windows\\" in task_name:
                            continue  # keep output focused on non-builtin or user tasks
                        entries.append(
                            StartupEntry(
                                entry_id=f"schtask:{task_name}",
                                name=Path(task_name).name,
                                command=task_name,
                                source_type="scheduled_task",
                                location=task_name,
                                enabled=status.lower() != "disabled",
                            )
                        )
        except (OSError, subprocess.SubprocessError):
            pass

        return entries

    def discover_services(self) -> List[ServiceRecord]:
        services: List[ServiceRecord] = []
        try:
            for svc in psutil.win_service_iter():
                try:
                    info = svc.as_dict()
                    services.append(
                        ServiceRecord(
                            service_id=f"win_svc:{info['name']}",
                            name=info["name"],
                            display_name=info.get("display_name") or info["name"],
                            status=info.get("status") or "unknown",
                            startup_type=info.get("start_type") or "unknown",
                            pid=info.get("pid"),
                            exe_path=info.get("binpath"),
                            username=info.get("username"),
                            source="windows_scm",
                        )
                    )
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    continue
        except Exception:
            pass

        if not services:
            for p in psutil.process_iter(["pid", "name", "exe", "username", "status"]):
                try:
                    info = p.info
                    uname = (info.get("username") or "").upper()
                    is_svc_acct = any(s in uname for s in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"))
                    is_sess0 = False
                    try:
                        is_sess0 = p.session_id() == 0  # type: ignore[attr-defined]
                    except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError):
                        pass
                    if is_svc_acct or is_sess0:
                        services.append(
                            ServiceRecord(
                                service_id=f"win_proc_svc:{info['pid']}",
                                name=info.get("name") or f"pid-{info['pid']}",
                                display_name=info.get("name") or "background_service",
                                status=info.get("status") or "running",
                                pid=info["pid"],
                                exe_path=info.get("exe"),
                                username=info.get("username"),
                                source="proc_session0_fallback",
                            )
                        )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        return services

    def get_persistence_watch_paths(self) -> List[str]:
        candidates = [
            str(Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup"),
            str(Path(os.environ.get("PROGRAMDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup"),
        ]
        return [p for p in candidates if os.path.isdir(p)]

    def create_native_collectors(self) -> List[NativeEventCollector]:
        # Cross-platform watchdog + psutil event collector handles Windows live events cleanly;
        # a future ETW adapter can be added here without changing any engine interfaces.
        return []
