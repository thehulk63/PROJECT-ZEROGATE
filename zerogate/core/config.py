"""Configuration for ZEROGATE Task 01 monitoring and dashboard."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import List


@dataclass
class MonitorConfig:
    """Runtime configuration with resource-efficient defaults."""

    data_dir: Path = field(default_factory=lambda: Path.cwd() / "zerogate_data")
    discovery_interval_sec: float = 5.0
    startup_scan_interval_sec: float = 30.0
    service_scan_interval_sec: float = 30.0
    event_poll_interval_sec: float = 1.0
    health_check_interval_sec: float = 5.0
    max_events_retained: int = 1000
    max_alerts_retained: int = 500
    enable_hashing: bool = True
    enable_native_linux_collectors: bool = True
    enable_filesystem_watchers: bool = True
    dashboard_host: str = "127.0.0.1"
    dashboard_port: int = 8765
    interpreters: List[str] = field(
        default_factory=lambda: [
            "bash",
            "sh",
            "zsh",
            "dash",
            "fish",
            "python",
            "python3",
            "perl",
            "ruby",
            "node",
            "nodejs",
            "php",
            "pwsh",
            "powershell",
            "cmd",
            "cmd.exe",
            "powershell.exe",
            "wscript.exe",
            "cscript.exe",
        ]
    )
