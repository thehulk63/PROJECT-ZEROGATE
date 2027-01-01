# PROJECT_CONTEXT.md — PROJECT ZEROGATE

## Current Status
- **Active Module**: Task 01 — Background Application Discovery and Monitoring Foundation
- **Version**: `0.1.0`
- **State**: Implemented and unit/integration tested on Windows host; Linux-native collectors (`/proc`, `AF_NETLINK`, `auditd`, `fanotify`, `systemd`/XDG/cron) implemented and verified via unit/fixture tests.

## Architecture Summary
- `zerogate/core/` — Shared dataclasses, configuration, privacy redaction, safe hashing, atomic `0600` JSON persistence.
- `zerogate/adapters/` — `PlatformAdapter` abstraction with `LinuxAdapter` and `WindowsAdapter` (extensible for macOS).
- `zerogate/engines/` — The 7 modular engines (Process Discovery, Startup Discovery, Service Discovery, Live Event Collector, Inventory Manager, Health Manager, Dashboard).
- `zerogate/monitor.py` & `zerogate/cli.py` — Orchestrator and CLI/Uvicorn runner.
- `tests/` — 13 `unittest` cases covering privacy, Linux `/proc` & startup parsers, inventory classification, health gap detection, live child process lineage/termination, and dashboard HTTP endpoints.

## Next Planned Modules (Not Yet Implemented)
- Policy engine, mobile approval workflow, execution blocking, and quarantine (explicitly deferred beyond Task 01).
