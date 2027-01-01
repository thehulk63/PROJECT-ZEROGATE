"""Integration tests for ZeroGateMonitor, controlled child process detection,
health gap reporting, and the Starlette dashboard API.
"""

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from zerogate.core.config import MonitorConfig
from zerogate.core.models import EventType, SensorHealth, SensorState
from zerogate.engines.dashboard import create_dashboard_app
from zerogate.engines.health_manager import MonitoringHealthManager
from zerogate.monitor import ZeroGateMonitor


class TestMonitorIntegration(unittest.TestCase):
    def test_live_process_creation_parent_child_and_termination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = MonitorConfig(
                data_dir=Path(tmp),
                enable_hashing=False,  # keep test cycle ultra-fast
                enable_filesystem_watchers=False,
            )
            monitor = ZeroGateMonitor(config=cfg)
            monitor.start()
            try:
                baseline_snap = monitor.get_snapshot()
                self.assertGreater(baseline_snap["summary"]["total_running_processes"], 0)
                self.assertGreaterEqual(baseline_snap["summary"]["background_processes"], 0)
                self.assertIsInstance(baseline_snap["summary"]["background_services"], int)

                # Launch a controlled test child process
                child = subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(1.5)"]
                )
                try:
                    time.sleep(0.3)
                    monitor.run_process_cycle()

                    proc_info = monitor.get_process(child.pid)
                    self.assertIsNotNone(proc_info)
                    self.assertEqual(proc_info["ppid"], os.getpid())

                    snap = monitor.get_snapshot()
                    self.assertIn(child.pid, snap["newly_detected_pids"])
                    create_events = [
                        e
                        for e in snap["recent_events"]
                        if e["event_type"] == EventType.PROCESS_CREATE.value and e["pid"] == child.pid
                    ]
                    self.assertTrue(len(create_events) >= 1)
                finally:
                    child.wait(timeout=5)

                # Verify termination detection
                monitor.run_process_cycle()
                snap_after = monitor.get_snapshot()
                exit_events = [
                    e
                    for e in snap_after["recent_events"]
                    if e["event_type"] == EventType.PROCESS_EXIT.value and e["pid"] == child.pid
                ]
                self.assertTrue(len(exit_events) >= 1)

                # Verify resource efficiency
                self.assertLess(snap_after["health"]["self_memory_mb"], 512.0)
            finally:
                monitor.stop()

    def test_monitoring_interruption_and_gap_reporting(self) -> None:
        hm = MonitoringHealthManager(stale_after_sec=1.0)
        hm.update_sensors(
            [
                SensorHealth(
                    sensor_name="linux_netlink_proc",
                    state=SensorState.UNAVAILABLE,
                    mechanism="AF_NETLINK",
                    last_error="Permission denied",
                )
            ]
        )
        status = hm.get_overall_status()
        self.assertEqual(status["status"], "UNAVAILABLE")
        self.assertEqual(status["active_gaps_count"], 1)
        self.assertIn("never guarantees", status["safety_disclaimer"])

        hm.record_interruption("process_delta_collector", "Simulated collection fault")
        self.assertEqual(hm.get_overall_status()["active_gaps_count"], 2)

    def test_dashboard_http_endpoints(self) -> None:
        async def _call_asgi(app, path: str):
            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "GET",
                "scheme": "http",
                "path": path,
                "raw_path": path.encode("utf-8"),
                "query_string": b"",
                "headers": [],
                "server": ("127.0.0.1", 8765),
            }
            messages = []

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(message):
                messages.append(message)

            await app(scope, receive, send)
            status = next(m["status"] for m in messages if m["type"] == "http.response.start")
            body = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
            return status, body.decode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            cfg = MonitorConfig(
                data_dir=Path(tmp),
                enable_hashing=False,
                enable_filesystem_watchers=False,
            )
            monitor = ZeroGateMonitor(config=cfg)
            monitor.start()
            try:
                app = create_dashboard_app(monitor)

                s_home, b_home = asyncio.run(_call_asgi(app, "/"))
                self.assertEqual(s_home, 200)
                self.assertIn("PROJECT ZEROGATE", b_home)

                s_snap, b_snap = asyncio.run(_call_asgi(app, "/api/snapshot"))
                self.assertEqual(s_snap, 200)
                payload = json.loads(b_snap)
                self.assertIn("summary", payload)
                self.assertIn("health", payload)

                s_proc, b_proc = asyncio.run(_call_asgi(app, f"/api/processes/{os.getpid()}"))
                self.assertEqual(s_proc, 200)
                self.assertEqual(json.loads(b_proc)["pid"], os.getpid())

                s_missing, _ = asyncio.run(_call_asgi(app, "/api/processes/9999999"))
                self.assertEqual(s_missing, 404)
            finally:
                monitor.stop()


if __name__ == "__main__":
    unittest.main()
