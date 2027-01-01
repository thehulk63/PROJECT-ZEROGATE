"""CLI entrypoint for PROJECT ZEROGATE Task 01."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import uvicorn

from zerogate.core.config import MonitorConfig
from zerogate.engines.dashboard import create_dashboard_app
from zerogate.monitor import ZeroGateMonitor


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="zerogate",
        description="PROJECT ZEROGATE Task 01: Background Application Discovery & Monitoring",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Dashboard bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Dashboard port (default: 8765)")
    parser.add_argument("--data-dir", default="zerogate_data", help="Directory for persisted snapshots")
    parser.add_argument(
        "--snapshot-only",
        action="store_true",
        help="Run one discovery cycle, print summary JSON, and exit",
    )
    args = parser.parse_args()

    config = MonitorConfig(
        data_dir=Path(args.data_dir),
        dashboard_host=args.host,
        dashboard_port=args.port,
    )
    monitor = ZeroGateMonitor(config=config)

    if args.snapshot_only:
        monitor.start()
        try:
            snap = monitor.get_snapshot()
            print(json.dumps({"summary": snap["summary"], "health": snap["health"]}, indent=2))
        finally:
            monitor.stop()
        return 0

    monitor.start()
    app = create_dashboard_app(monitor)
    try:
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    finally:
        monitor.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
