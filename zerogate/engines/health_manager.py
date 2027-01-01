"""6. Monitoring Health Manager.

Tracks sensor health, detects monitoring interruptions and telemetry blind spots,
monitors self-resource consumption, and enforces the ZEROGATE principle:
never claim the system is completely safe merely because no suspicious event was detected.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional

import psutil

from zerogate.core.models import (
    MonitoringGap,
    SensorHealth,
    SensorState,
    utc_now_iso,
)


class MonitoringHealthManager:
    """Monitors sensor reliability, gaps, interruptions, and resource usage."""

    def __init__(self, stale_after_sec: float = 20.0) -> None:
        self._stale_after_sec = stale_after_sec
        self._sensors: Dict[str, SensorHealth] = {}
        self._gaps: Dict[str, MonitoringGap] = {}
        self._self_proc = psutil.Process()
        self._started_at = utc_now_iso()

    def update_sensors(self, sensor_healths: List[SensorHealth]) -> None:
        """Ingest latest sensor health reports and detect new or resolved gaps."""
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()

        for sh in sensor_healths:
            self._sensors[sh.sensor_name] = sh

            # Detect stale heartbeat on sensors claiming to be ACTIVE
            if sh.state == SensorState.ACTIVE and sh.last_heartbeat:
                try:
                    hb = datetime.fromisoformat(sh.last_heartbeat)
                    if (now_dt - hb).total_seconds() > self._stale_after_sec:
                        sh.state = SensorState.DEGRADED
                        sh.last_error = f"Heartbeat stale (>{self._stale_after_sec}s)"
                except ValueError:
                    pass

            if sh.state in (SensorState.UNAVAILABLE, SensorState.DEGRADED, SensorState.STOPPED):
                reason = sh.last_error or sh.limitations or f"Sensor state is {sh.state.value}"
                self._open_gap(sh.sensor_name, reason, now_iso)
            else:
                self._close_gap(sh.sensor_name, now_iso)

    def record_interruption(self, sensor_name: str, reason: str) -> MonitoringGap:
        """Explicitly record a monitoring interruption or collection error."""
        now_iso = utc_now_iso()
        if sensor_name in self._sensors:
            self._sensors[sensor_name].state = SensorState.DEGRADED
            self._sensors[sensor_name].error_count += 1
            self._sensors[sensor_name].last_error = reason
        return self._open_gap(sensor_name, reason, now_iso)

    def _open_gap(self, sensor_name: str, reason: str, timestamp: str) -> MonitoringGap:
        existing = self._gaps.get(sensor_name)
        if existing and existing.active:
            existing.reason = reason
            return existing
        gap = MonitoringGap(
            gap_id=str(uuid.uuid4()),
            sensor_name=sensor_name,
            started_at=timestamp,
            reason=reason,
            active=True,
        )
        self._gaps[sensor_name] = gap
        return gap

    def _close_gap(self, sensor_name: str, timestamp: str) -> None:
        existing = self._gaps.get(sensor_name)
        if existing and existing.active:
            existing.active = False
            existing.ended_at = timestamp

    def get_active_gaps(self) -> List[MonitoringGap]:
        return [g for g in self._gaps.values() if g.active]

    def get_all_gaps(self) -> List[MonitoringGap]:
        return list(self._gaps.values())

    def get_overall_status(self) -> Dict[str, object]:
        """Return overall monitoring health summary without false safety guarantees."""
        sensors = list(self._sensors.values())
        active_gaps = self.get_active_gaps()

        if not sensors:
            status = "UNAVAILABLE"
        elif all(s.state == SensorState.ACTIVE for s in sensors) and not active_gaps:
            status = "HEALTHY"
        elif any(s.state == SensorState.ACTIVE for s in sensors):
            status = "DEGRADED_WITH_GAPS"
        else:
            status = "UNAVAILABLE"

        try:
            mem_mb = round(self._self_proc.memory_info().rss / (1024 * 1024), 2)
            cpu_pct = self._self_proc.cpu_percent(interval=None)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            mem_mb = 0.0
            cpu_pct = 0.0

        return {
            "status": status,
            "started_at": self._started_at,
            "last_checked": utc_now_iso(),
            "active_gaps_count": len(active_gaps),
            "active_gaps": [g.to_dict() for g in active_gaps],
            "sensors": [s.to_dict() for s in sensors],
            "self_cpu_percent": cpu_pct,
            "self_memory_mb": mem_mb,
            "safety_disclaimer": (
                "Telemetry coverage reflects observed OS sensors only. "
                "Absence of alerts never guarantees the absence of compromise."
            ),
        }
