# PROJECT ZEROGATE — Task 01: Background Application Discovery & Monitoring Foundation

**PROJECT ZEROGATE** is an Adaptive Active Cyber Defence Platform. **Task 01** implements the independent discovery, continuous monitoring, inventory classification, health tracking, and dashboard foundation.

> **Scope Notice:** Task 01 is strictly read-only telemetry and visibility. It does **not** terminate processes, modify applications, quarantine files, or perform active blocking.

---

## Modular Folder Structure

```text
practical/
├── zerogate/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py                  # CLI entrypoint (--snapshot-only, --host, --port)
│   ├── monitor.py              # ZeroGateMonitor orchestrator
│   ├── core/
│   │   ├── config.py           # MonitorConfig (intervals, retention, interpreters)
│   │   ├── models.py           # Typed dataclasses & enums across all modules
│   │   └── privacy.py          # Command-line secret redaction, safe SHA-256, 0600 JSON writes
│   ├── adapters/
│   │   ├── base.py             # Abstract PlatformAdapter & NativeEventCollector
│   │   ├── linux.py            # /proc, systemd, XDG, cron, Netlink, auditd, fanotify
│   │   └── windows.py          # psutil, winreg, PE authenticode, SCM, schtasks
│   └── engines/
│       ├── process_discovery.py    # 1. Process Discovery Engine
│       ├── startup_discovery.py    # 2. Startup Application Discovery Engine
│       ├── service_discovery.py    # 3. Background Service Discovery Engine
│       ├── event_collector.py      # 4. Live Process Event Collector
│       ├── inventory_manager.py    # 5. Application Inventory Manager
│       ├── health_manager.py       # 6. Monitoring Health Manager
│       └── dashboard.py            # 7. Dashboard and Alert Interface (Starlette + Uvicorn)
├── tests/
│   ├── test_privacy.py
│   ├── test_linux_adapter.py
│   ├── test_inventory.py
│   └── test_monitor_integration.py
├── docs/
│   └── ARCHITECTURE.md
├── PROJECT_CONTEXT.md
├── requirements.txt
└── README.md
```

---

## Dependencies

Listed in `requirements.txt`:
- `psutil>=5.9.0` — Cross-platform process, network, and service inventory
- `starlette>=0.36.0` — Lightweight ASGI web dashboard and JSON API
- `uvicorn>=0.27.0` — ASGI server
- `watchdog>=4.0.0` — Filesystem persistence monitoring (`inotify` on Linux, `ReadDirectoryChangesW` on Windows)
- `pefile>=2023.2.7` — Read-only PE Authenticode directory inspection on Windows

---

## Installation

```bash
python -m venv .venv
# Linux:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

---

## Execution

### Run the Live Monitoring Dashboard

```bash
python -m zerogate --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765/` in your browser.

API endpoints:
- `GET /` — Interactive monitoring dashboard
- `GET /api/snapshot` — Full telemetry snapshot JSON
- `GET /api/processes/{pid}` — Detailed process inspection JSON
- `GET /api/health` — Sensor health, active monitoring gaps, and resource usage

### Run a Single Discovery Snapshot (Headless)

```bash
python -m zerogate --snapshot-only
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```
