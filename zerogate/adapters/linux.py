"""Linux-native telemetry adapter for PROJECT ZEROGATE.

Implements:
- /proc/<pid> inspection (status, stat, fd, maps, environ GUI check without secret storage)
- Startup discovery (XDG autostart, systemd units/timers, cron, rc.local, profile.d)
- Background service discovery (systemctl + /proc daemon fallback)
- Native event collectors:
  * LinuxNetlinkProcCollector (AF_NETLINK NETLINK_CONNECTOR proc events)
  * LinuxAuditLogCollector (auditd /var/log/audit/audit.log tail)
  * LinuxFanotifyCollector (libc fanotify_init / fanotify_mark)
- Binary ownership & ELF/package metadata (stat UID/GID, dpkg/rpm read-only lookup)
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import re
import socket
import stat
import struct
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import psutil

from zerogate.adapters.base import NativeEventCollector, PlatformAdapter
from zerogate.core.models import (
    EventType,
    ProcessEvent,
    SensorHealth,
    SensorState,
    ServiceRecord,
    StartupEntry,
    utc_now_iso,
)

# Netlink connector constants (Linux kernel <linux/cn_proc.h>)
NETLINK_CONNECTOR = 11
CN_IDX_PROC = 1
CN_VAL_PROC = 1
PROC_CN_MCAST_LISTEN = 1
PROC_CN_MCAST_IGNORE = 2
PROC_EVENT_NONE = 0x00000000
PROC_EVENT_FORK = 0x00000001
PROC_EVENT_EXEC = 0x00000002
PROC_EVENT_UID = 0x00000004
PROC_EVENT_GID = 0x00000040
PROC_EVENT_EXIT = 0x80000000

AUDIT_SYSCALL_RE = re.compile(
    r"type=(SYSCALL|EXECVE|SOCKADDR|USER_CMD).*?msg=audit\([^)]+\):(?P<body>.*)"
)
AUDIT_KV_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')


def parse_proc_status(status_text: str) -> Dict[str, str]:
    """Parse /proc/<pid>/status key:value lines safely."""
    parsed: Dict[str, str] = {}
    for line in status_text.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        parsed[key.strip()] = val.strip()
    return parsed


def determine_linux_privilege(status_map: Dict[str, str]) -> str:
    """Derive privilege level from Uid / CapEff fields in /proc/<pid>/status."""
    uid_line = status_map.get("Uid", "")
    parts = uid_line.split()
    real_uid = int(parts[0]) if len(parts) >= 1 and parts[0].isdigit() else -1
    eff_uid = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else -1

    cap_eff_hex = status_map.get("CapEff", "0")
    try:
        cap_eff = int(cap_eff_hex, 16)
    except ValueError:
        cap_eff = 0

    if eff_uid == 0:
        return "root"
    if real_uid != eff_uid and eff_uid != -1:
        return "elevated_suid"
    if cap_eff != 0:
        return "capabilities"
    if real_uid >= 0:
        return "standard_user"
    return "unknown"


def parse_desktop_file(path: Path, user: Optional[str] = None) -> Optional[StartupEntry]:
    """Parse an XDG .desktop autostart file without executing anything."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except (OSError, PermissionError):
        return None

    in_entry = False
    fields: Dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            in_entry = line == "[Desktop Entry]"
            continue
        if in_entry and "=" in line:
            k, v = line.split("=", 1)
            fields[k.strip()] = v.strip()

    exec_cmd = fields.get("Exec")
    if not exec_cmd:
        return None

    hidden = fields.get("Hidden", "false").lower() == "true"
    nodisplay = fields.get("X-GNOME-Autostart-enabled", "true").lower() == "false"
    enabled = not (hidden or nodisplay)
    name = fields.get("Name", path.stem)
    exe_token = exec_cmd.split()[0] if exec_cmd.split() else None

    return StartupEntry(
        entry_id=f"xdg:{path}",
        name=name,
        command=exec_cmd,
        source_type="xdg_autostart",
        location=str(path),
        enabled=enabled,
        user=user,
        exe_path=exe_token,
    )


def parse_crontab_lines(text: str, location: str, has_user_field: bool) -> List[StartupEntry]:
    """Parse /etc/crontab, /etc/cron.d/*, or user crontab lines."""
    entries: List[StartupEntry] = []
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line.split()[0] and not line.startswith("@"):
            continue
        parts = line.split()
        if line.startswith("@"):
            min_parts = 3 if has_user_field else 2
            if len(parts) < min_parts:
                continue
            user = parts[1] if has_user_field else None
            cmd = " ".join(parts[2:] if has_user_field else parts[1:])
        else:
            min_parts = 7 if has_user_field else 6
            if len(parts) < min_parts:
                continue
            user = parts[5] if has_user_field else None
            cmd = " ".join(parts[6:] if has_user_field else parts[5:])

        exe_token = cmd.split()[0] if cmd.split() else None
        entries.append(
            StartupEntry(
                entry_id=f"cron:{location}:{idx}",
                name=f"cron@{Path(location).name}:{idx}",
                command=cmd,
                source_type="cron",
                location=location,
                enabled=True,
                user=user,
                exe_path=exe_token,
            )
        )
    return entries


def parse_systemd_unit_exec(unit_path: Path) -> Optional[str]:
    """Extract ExecStart from a systemd .service unit file."""
    try:
        text = unit_path.read_text(encoding="utf-8", errors="replace")
    except (OSError, PermissionError):
        return None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("ExecStart="):
            return line.split("=", 1)[1].strip().lstrip("-@+!")
    return None


class LinuxNetlinkProcCollector(NativeEventCollector):
    """Real Linux AF_NETLINK NETLINK_CONNECTOR process event listener.

    Receives kernel fork/exec/exit/uid/gid notifications in real time without polling.
    Requires CAP_NET_ADMIN / root on Linux; degrades cleanly with explicit gap notice.
    """

    name = "linux_netlink_proc"
    mechanism = "AF_NETLINK (NETLINK_CONNECTOR / CN_IDX_PROC)"

    def __init__(self) -> None:
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._emit: Optional[Callable[[ProcessEvent], None]] = None
        self._health = SensorHealth(
            sensor_name=self.name,
            state=SensorState.STOPPED,
            mechanism=self.mechanism,
        )

    def start(self, emit_event: Callable[[ProcessEvent], None]) -> SensorHealth:
        self._emit = emit_event
        self._stop_event.clear()

        if not hasattr(socket, "AF_NETLINK"):
            self._health.state = SensorState.UNAVAILABLE
            self._health.last_error = "AF_NETLINK not supported on this Python/OS build"
            self._health.limitations = "Requires Linux kernel AF_NETLINK support"
            return self._health

        try:
            sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
            sock.bind((os.getpid(), CN_IDX_PROC))
            sock.settimeout(1.0)
            # Send PROC_CN_MCAST_LISTEN subscription
            cn_msg = struct.pack("=IIIIHH", CN_IDX_PROC, CN_VAL_PROC, 0, 0, 4, 0)
            payload = cn_msg + struct.pack("=I", PROC_CN_MCAST_LISTEN)
            nl_len = 16 + len(payload)
            nl_hdr = struct.pack("=IHHII", nl_len, 3, 0, 0, os.getpid())
            sock.send(nl_hdr + payload)

            self._sock = sock
            self._health.state = SensorState.ACTIVE
            self._health.last_error = None
            self._health.last_heartbeat = utc_now_iso()
            self._thread = threading.Thread(target=self._loop, name="zerogate-netlink", daemon=True)
            self._thread.start()
        except (PermissionError, OSError) as exc:
            self._health.state = SensorState.UNAVAILABLE
            self._health.last_error = f"{type(exc).__name__}: {exc}"
            self._health.limitations = "Kernel proc connector requires CAP_NET_ADMIN or root"
        return self._health

    def _loop(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                data = self._sock.recv(4096)
                self._health.last_heartbeat = utc_now_iso()
                if len(data) < 36:
                    continue
                # nlmsghdr (16) + cn_msg (20) -> proc_event starts at 36
                what = struct.unpack_from("=I", data, 36)[0]
                if what == PROC_EVENT_FORK and len(data) >= 68:
                    parent_tgid, child_tgid = struct.unpack_from("=II", data, 56)
                    self._emit_proc_event(EventType.PROCESS_CREATE, child_tgid, parent_tgid, "kernel fork")
                elif what == PROC_EVENT_EXEC and len(data) >= 60:
                    tgid = struct.unpack_from("=I", data, 56)[0]
                    self._emit_proc_event(EventType.PROCESS_CREATE, tgid, None, "kernel exec")
                elif what == PROC_EVENT_EXIT and len(data) >= 60:
                    tgid = struct.unpack_from("=I", data, 56)[0]
                    self._emit_proc_event(EventType.PROCESS_EXIT, tgid, None, "kernel exit")
                elif what in (PROC_EVENT_UID, PROC_EVENT_GID) and len(data) >= 60:
                    tgid = struct.unpack_from("=I", data, 56)[0]
                    self._emit_proc_event(EventType.PRIVILEGE_CHANGE, tgid, None, "kernel uid/gid change")
            except socket.timeout:
                self._health.last_heartbeat = utc_now_iso()
            except OSError as exc:
                self._health.error_count += 1
                self._health.last_error = str(exc)
                self._health.state = SensorState.DEGRADED
                time.sleep(0.5)

    def _emit_proc_event(
        self, etype: EventType, pid: int, ppid: Optional[int], summary: str
    ) -> None:
        if not self._emit:
            return
        self._health.events_collected += 1
        self._emit(
            ProcessEvent(
                event_id=str(uuid.uuid4()),
                timestamp=utc_now_iso(),
                event_type=etype,
                pid=pid,
                ppid=ppid,
                source_collector=self.name,
                summary=f"{summary} pid={pid}",
            )
        )

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self._health.state = SensorState.STOPPED

    def health(self) -> SensorHealth:
        return self._health


class LinuxAuditLogCollector(NativeEventCollector):
    """Tails Linux auditd log (/var/log/audit/audit.log) for SYSCALL/EXECVE/SOCKADDR events."""

    name = "linux_auditd"
    mechanism = "Linux Audit (/var/log/audit/audit.log)"

    def __init__(self, log_path: str = "/var/log/audit/audit.log") -> None:
        self._log_path = Path(log_path)
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._emit: Optional[Callable[[ProcessEvent], None]] = None
        self._health = SensorHealth(
            sensor_name=self.name,
            state=SensorState.STOPPED,
            mechanism=self.mechanism,
        )

    def start(self, emit_event: Callable[[ProcessEvent], None]) -> SensorHealth:
        self._emit = emit_event
        self._stop_event.clear()

        if not self._log_path.exists():
            self._health.state = SensorState.UNAVAILABLE
            self._health.last_error = f"{self._log_path} not found (auditd not running or not installed)"
            self._health.limitations = "Install and enable auditd for kernel syscall/execve telemetry"
            return self._health

        if not os.access(self._log_path, os.R_OK):
            self._health.state = SensorState.UNAVAILABLE
            self._health.last_error = f"Permission denied reading {self._log_path}"
            self._health.limitations = "Reading audit.log requires root or audit group membership"
            return self._health

        self._health.state = SensorState.ACTIVE
        self._health.last_heartbeat = utc_now_iso()
        self._thread = threading.Thread(target=self._tail_loop, name="zerogate-auditd", daemon=True)
        self._thread.start()
        return self._health

    def _tail_loop(self) -> None:
        try:
            with open(self._log_path, "r", encoding="utf-8", errors="replace") as fh:
                fh.seek(0, os.SEEK_END)
                while not self._stop_event.is_set():
                    line = fh.readline()
                    self._health.last_heartbeat = utc_now_iso()
                    if not line:
                        time.sleep(0.5)
                        continue
                    self._parse_line(line)
        except (OSError, PermissionError) as exc:
            self._health.error_count += 1
            self._health.last_error = str(exc)
            self._health.state = SensorState.DEGRADED

    def _parse_line(self, line: str) -> None:
        m = AUDIT_SYSCALL_RE.search(line)
        if not m or not self._emit:
            return
        rec_type = m.group(1)
        kv = {k: v.strip('"') for k, v in AUDIT_KV_RE.findall(m.group("body"))}
        pid = int(kv["pid"]) if kv.get("pid", "").isdigit() else None
        ppid = int(kv["ppid"]) if kv.get("ppid", "").isdigit() else None
        exe = kv.get("exe")
        comm = kv.get("comm")

        etype = EventType.PROCESS_CREATE if rec_type in ("EXECVE", "SYSCALL") else EventType.NETWORK_CONNECTION
        self._health.events_collected += 1
        self._emit(
            ProcessEvent(
                event_id=str(uuid.uuid4()),
                timestamp=utc_now_iso(),
                event_type=etype,
                pid=pid,
                ppid=ppid,
                process_name=comm,
                exe_path=exe,
                source_collector=self.name,
                summary=f"auditd {rec_type} comm={comm or '?'} pid={pid}",
                details={"audit_type": rec_type},
            )
        )

    def stop(self) -> None:
        self._stop_event.set()
        self._health.state = SensorState.STOPPED

    def health(self) -> SensorHealth:
        return self._health


class LinuxFanotifyCollector(NativeEventCollector):
    """Linux fanotify execution/file-access collector via libc syscalls.

    Uses fanotify_init / fanotify_mark when CAP_SYS_ADMIN is available.
    Note: fanotify alone cannot see inside-process script interpretation; it
    complements Netlink/auditd for binary execution and sensitive file access.
    """

    name = "linux_fanotify"
    mechanism = "Linux fanotify (FAN_OPEN_EXEC / FAN_OPEN)"

    FAN_CLASS_NOTIF = 0x00000000
    FAN_MARK_ADD = 0x00000001
    FAN_MARK_MOUNT = 0x00000010
    FAN_OPEN_EXEC = 0x00001000
    AT_FDCWD = -100

    def __init__(self, watch_mount: str = "/") -> None:
        self._watch_mount = watch_mount
        self._fd: Optional[int] = None
        self._stop_event = threading.Event()
        self._health = SensorHealth(
            sensor_name=self.name,
            state=SensorState.STOPPED,
            mechanism=self.mechanism,
        )

    def start(self, emit_event: Callable[[ProcessEvent], None]) -> SensorHealth:
        self._stop_event.clear()
        libc_name = ctypes.util.find_library("c")
        if not libc_name:
            self._health.state = SensorState.UNAVAILABLE
            self._health.last_error = "libc not found"
            return self._health

        try:
            libc = ctypes.CDLL(libc_name, use_errno=True)
            if not hasattr(libc, "fanotify_init") or not hasattr(libc, "fanotify_mark"):
                self._health.state = SensorState.UNAVAILABLE
                self._health.last_error = "fanotify syscalls not exposed in libc"
                return self._health

            fd = libc.fanotify_init(self.FAN_CLASS_NOTIF, os.O_RDONLY | os.O_CLOEXEC)
            if fd < 0:
                err = ctypes.get_errno()
                self._health.state = SensorState.UNAVAILABLE
                self._health.last_error = f"fanotify_init failed: errno={err} ({os.strerror(err)})"
                self._health.limitations = "fanotify requires CAP_SYS_ADMIN (or root)"
                return self._health

            res = libc.fanotify_mark(
                fd,
                self.FAN_MARK_ADD | self.FAN_MARK_MOUNT,
                ctypes.c_uint64(self.FAN_OPEN_EXEC),
                self.AT_FDCWD,
                self._watch_mount.encode("utf-8"),
            )
            if res < 0:
                err = ctypes.get_errno()
                os.close(fd)
                self._health.state = SensorState.UNAVAILABLE
                self._health.last_error = f"fanotify_mark failed: errno={err} ({os.strerror(err)})"
                return self._health

            self._fd = fd
            self._health.state = SensorState.ACTIVE
            self._health.last_heartbeat = utc_now_iso()
            threading.Thread(
                target=self._read_loop, args=(emit_event,), name="zerogate-fanotify", daemon=True
            ).start()
        except Exception as exc:
            self._health.state = SensorState.UNAVAILABLE
            self._health.last_error = str(exc)
        return self._health

    def _read_loop(self, emit_event: Callable[[ProcessEvent], None]) -> None:
        assert self._fd is not None
        # struct fanotify_event_metadata is 24 bytes on 64-bit Linux
        while not self._stop_event.is_set():
            try:
                buf = os.read(self._fd, 4096)
                self._health.last_heartbeat = utc_now_iso()
                offset = 0
                while offset + 24 <= len(buf):
                    event_len, _ver, _res, metadata_len, mask, fd, pid = struct.unpack_from(
                        "=IBBHQii", buf, offset
                    )
                    if fd >= 0:
                        os.close(fd)
                    if event_len <= 0:
                        break
                    self._health.events_collected += 1
                    emit_event(
                        ProcessEvent(
                            event_id=str(uuid.uuid4()),
                            timestamp=utc_now_iso(),
                            event_type=EventType.FILE_ACCESS,
                            pid=pid,
                            source_collector=self.name,
                            summary=f"fanotify exec/open mask={hex(mask)} pid={pid}",
                            details={"mask": mask},
                        )
                    )
                    offset += max(event_len, metadata_len)
            except OSError as exc:
                self._health.error_count += 1
                self._health.last_error = str(exc)
                self._health.state = SensorState.DEGRADED
                time.sleep(0.5)

    def stop(self) -> None:
        self._stop_event.set()
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None
        self._health.state = SensorState.STOPPED

    def health(self) -> SensorHealth:
        return self._health


class LinuxAdapter(PlatformAdapter):
    """Linux platform adapter combining /proc, systemd/cron/XDG, and native collectors."""

    platform_name = "linux"

    def __init__(self, proc_root: str = "/proc") -> None:
        self._proc_root = Path(proc_root)
        self._pkg_cache: Dict[str, Optional[str]] = {}

    def enrich_process(self, pid: int, exe_path: Optional[str]) -> Dict[str, Any]:
        proc_dir = self._proc_root / str(pid)
        privilege = "unknown"
        has_visible_ui: Optional[bool] = None
        is_background: Optional[bool] = None
        loaded_libs = 0

        status_path = proc_dir / "status"
        try:
            status_map = parse_proc_status(status_path.read_text(encoding="utf-8", errors="replace"))
            privilege = determine_linux_privilege(status_map)
        except (OSError, PermissionError):
            pass

        # Check GUI environment presence without reading/storing secret env values
        environ_path = proc_dir / "environ"
        try:
            raw_env = environ_path.read_bytes()
            has_gui_env = b"DISPLAY=" in raw_env or b"WAYLAND_DISPLAY=" in raw_env
            has_visible_ui = has_gui_env
        except (OSError, PermissionError):
            has_visible_ui = None

        # Check controlling terminal from /proc/<pid>/stat (field 7 is tty_nr)
        try:
            stat_text = (proc_dir / "stat").read_text(encoding="utf-8", errors="replace")
            rparen = stat_text.rfind(")")
            if rparen != -1:
                fields = stat_text[rparen + 2 :].split()
                tty_nr = int(fields[4]) if len(fields) > 4 else 0
                if tty_nr == 0 and has_visible_ui is False:
                    is_background = True
                elif tty_nr == 0 and has_visible_ui is None:
                    is_background = True
                else:
                    is_background = False
        except (OSError, PermissionError, ValueError):
            pass

        # Count unique shared libraries mapped in /proc/<pid>/maps
        try:
            maps_text = (proc_dir / "maps").read_text(encoding="utf-8", errors="replace")
            libs = {
                line.split()[-1]
                for line in maps_text.splitlines()
                if ".so" in line and line.split()[-1].startswith("/")
            }
            loaded_libs = len(libs)
        except (OSError, PermissionError):
            pass

        sig_info, ownership = self.inspect_binary(exe_path)
        return {
            "privilege_level": privilege,
            "has_visible_ui": has_visible_ui,
            "is_background": is_background,
            "signature_info": sig_info,
            "ownership": ownership,
            "loaded_libraries_count": loaded_libs,
        }

    def inspect_binary(self, exe_path: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
        if not exe_path:
            return None, None
        ownership = None
        sig_info = None
        try:
            st = os.stat(exe_path)
            ownership = f"uid={st.st_uid},gid={st.st_gid},mode={oct(stat.S_IMODE(st.st_mode))}"
        except (OSError, PermissionError):
            return None, None

        if exe_path in self._pkg_cache:
            return self._pkg_cache[exe_path], ownership

        # Read-only package ownership check (dpkg / rpm) without executing the binary
        for cmd in (["dpkg", "-S", exe_path], ["rpm", "-qf", exe_path]):
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1.5)
                if proc.returncode == 0 and proc.stdout.strip():
                    sig_info = f"package:{proc.stdout.strip().splitlines()[0]}"
                    break
            except (OSError, subprocess.SubprocessError):
                continue

        self._pkg_cache[exe_path] = sig_info
        return sig_info, ownership

    def discover_startup_entries(self) -> List[StartupEntry]:
        entries: List[StartupEntry] = []

        # 1. XDG Autostart (.desktop)
        xdg_dirs = [
            (Path("/etc/xdg/autostart"), None),
            (Path.home() / ".config" / "autostart", os.environ.get("USER")),
        ]
        for folder, user in xdg_dirs:
            if folder.is_dir():
                for file in sorted(folder.glob("*.desktop")):
                    parsed = parse_desktop_file(file, user=user)
                    if parsed:
                        entries.append(parsed)

        # 2. Systemd enabled unit files
        systemd_dirs = [
            Path("/etc/systemd/system"),
            Path.home() / ".config" / "systemd" / "user",
        ]
        for sdir in systemd_dirs:
            if sdir.is_dir():
                for unit in sorted(sdir.rglob("*.service")):
                    exec_start = parse_systemd_unit_exec(unit)
                    if exec_start:
                        entries.append(
                            StartupEntry(
                                entry_id=f"systemd:{unit}",
                                name=unit.name,
                                command=exec_start,
                                source_type="systemd_unit",
                                location=str(unit),
                                enabled=True,
                                exe_path=exec_start.split()[0] if exec_start.split() else None,
                            )
                        )

        # 3. Cron jobs
        etc_crontab = Path("/etc/crontab")
        if etc_crontab.is_file():
            try:
                entries.extend(
                    parse_crontab_lines(
                        etc_crontab.read_text(encoding="utf-8", errors="replace"),
                        str(etc_crontab),
                        has_user_field=True,
                    )
                )
            except (OSError, PermissionError):
                pass

        cron_d = Path("/etc/cron.d")
        if cron_d.is_dir():
            for cfile in sorted(cron_d.iterdir()):
                if cfile.is_file():
                    try:
                        entries.extend(
                            parse_crontab_lines(
                                cfile.read_text(encoding="utf-8", errors="replace"),
                                str(cfile),
                                has_user_field=True,
                            )
                        )
                    except (OSError, PermissionError):
                        pass

        # 4. /etc/rc.local
        rc_local = Path("/etc/rc.local")
        if rc_local.is_file():
            entries.append(
                StartupEntry(
                    entry_id="rclocal:/etc/rc.local",
                    name="rc.local",
                    command=str(rc_local),
                    source_type="rc_local",
                    location=str(rc_local),
                    enabled=os.access(rc_local, os.X_OK),
                    exe_path=str(rc_local),
                )
            )

        return entries

    def discover_services(self) -> List[ServiceRecord]:
        services: List[ServiceRecord] = []
        try:
            proc = subprocess.run(
                ["systemctl", "list-units", "--type=service", "--all", "--no-pager", "--plain", "--no-legend"],
                capture_output=True,
                text=True,
                timeout=3.0,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    parts = line.split(None, 4)
                    if len(parts) < 4:
                        continue
                    unit_name, _load, active, sub = parts[:4]
                    desc = parts[4] if len(parts) > 4 else unit_name
                    services.append(
                        ServiceRecord(
                            service_id=f"systemd:{unit_name}",
                            name=unit_name,
                            display_name=desc,
                            status=f"{active}/{sub}",
                            source="systemd",
                        )
                    )
                return services
        except (OSError, subprocess.SubprocessError):
            pass

        # Fallback: identify daemon processes (PPID == 1)
        for p in psutil.process_iter(["pid", "ppid", "name", "exe", "username", "status"]):
            try:
                info = p.info
                if info.get("ppid") == 1:
                    services.append(
                        ServiceRecord(
                            service_id=f"daemon:{info['pid']}",
                            name=info.get("name") or f"pid-{info['pid']}",
                            display_name=info.get("name") or "daemon",
                            status=info.get("status") or "running",
                            pid=info["pid"],
                            exe_path=info.get("exe"),
                            username=info.get("username"),
                            source="proc_daemon_fallback",
                        )
                    )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return services

    def get_persistence_watch_paths(self) -> List[str]:
        candidates = [
            "/etc/systemd/system",
            "/etc/xdg/autostart",
            "/etc/cron.d",
            str(Path.home() / ".config" / "autostart"),
            str(Path.home() / ".config" / "systemd" / "user"),
        ]
        return [p for p in candidates if os.path.isdir(p)]

    def create_native_collectors(self) -> List[NativeEventCollector]:
        return [
            LinuxNetlinkProcCollector(),
            LinuxAuditLogCollector(),
            LinuxFanotifyCollector(),
        ]
