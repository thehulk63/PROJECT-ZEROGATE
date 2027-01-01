# PROJECT ZEROGATE — Task 01 Technical Architecture

## 1. Seven-Engine Separation

| # | Engine | Module | Responsibility |
|---|--------|--------|----------------|
| 1 | Process Discovery Engine | `zerogate/engines/process_discovery.py` | Enumerates processes, hashes executables (cached by path/size/mtime), redacts CLI secrets, maps PPID→PID trees, identifies interpreters & creation sources. |
| 2 | Startup Application Discovery Engine | `zerogate/engines/startup_discovery.py` | Discovers XDG autostart, systemd units, cron, rc.local (Linux) and Registry Run/Startup folders/Scheduled Tasks (Windows), emitting `startup_change` events. |
| 3 | Background Service Discovery Engine | `zerogate/engines/service_discovery.py` | Discovers system services/daemons (`systemctl` / `/proc` PPID=1 fallback on Linux; SCM / session-0 fallback on Windows) and detects new services or state changes. |
| 4 | Live Process Event Collector | `zerogate/engines/event_collector.py` | Orchestrates Linux native collectors (`AF_NETLINK` proc connector, `auditd`, `fanotify`), `watchdog` persistence watchers, and low-overhead process delta correlation. |
| 5 | Application Inventory Manager | `zerogate/engines/inventory_manager.py` | Multi-factor trust classification (`known_system`, `known_third_party`, `verified`, `unknown`, `requires_investigation`). Never equates `unknown` with malicious, and never trusts name, path, or signature alone. |
| 6 | Monitoring Health Manager | `zerogate/engines/health_manager.py` | Tracks sensor heartbeats, stale collectors, permission/privilege gaps, and self CPU/memory usage. Explicitly enforces that absence of alerts never implies guaranteed safety. |
| 7 | Dashboard and Alert Interface | `zerogate/engines/dashboard.py` | Serves the live web UI and JSON API for process inspection, alerts, startup entries, services, and coverage gaps. |

---

## 2. Linux Native Telemetry Design (`zerogate/adapters/linux.py`)

- **`/proc/<pid>` Inspection**: Reads `status` (UID/EUID/CapEff), `stat` (`tty_nr` for background/daemon detection), `environ` (presence of `DISPLAY`/`WAYLAND_DISPLAY` only, without storing env values), and `maps` (unique `.so` count).
- **`LinuxNetlinkProcCollector`**: Connects to `AF_NETLINK` (`NETLINK_CONNECTOR`, `CN_IDX_PROC`) for kernel `fork`, `exec`, `exit`, and `uid`/`gid` events. Requires `CAP_NET_ADMIN` / root; degrades cleanly with an explicit `MonitoringGap` if unprivileged.
- **`LinuxAuditLogCollector`**: Tails `/var/log/audit/audit.log` for `SYSCALL`, `EXECVE`, `SOCKADDR`, and `USER_CMD` records.
- **`LinuxFanotifyCollector`**: Uses `libc` `fanotify_init` and `fanotify_mark` (`FAN_OPEN_EXEC`) when `CAP_SYS_ADMIN` is present. Used alongside Netlink/auditd rather than alone, because `fanotify` does not observe intra-process script execution.
- **`watchdog` Persistence Watcher**: Uses kernel `inotify` on Linux to detect modifications in `/etc/systemd/system`, `/etc/xdg/autostart`, `/etc/cron.d`, and user autostart paths.

---

## 3. Security & Privacy Controls (`zerogate/core/privacy.py`)

- **Least Privilege & Read-Only**: Never executes discovered files, never kills or modifies processes.
- **CLI Secret Redaction**: Redacts `--password`, `--token`, `--secret`, `--api-key`, `Bearer ...`, and `https://user:pass@` credentials before storing or serving command lines.
- **Restricted Storage**: Persisted snapshots (`latest_snapshot.json`) are written atomically with `0600` permissions on POSIX.
- **Bounded Resource Usage**: SHA-256 hashing is capped at 100 MiB per file and cached by `(path, size, mtime_ns)`.
