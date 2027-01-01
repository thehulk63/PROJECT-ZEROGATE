"""Platform adapter factory."""

from __future__ import annotations

import platform

from zerogate.adapters.base import PlatformAdapter


def get_platform_adapter() -> PlatformAdapter:
    """Return the native PlatformAdapter for the current operating system."""
    system = platform.system().lower()
    if system == "linux":
        from zerogate.adapters.linux import LinuxAdapter

        return LinuxAdapter()
    if system == "windows":
        from zerogate.adapters.windows import WindowsAdapter

        return WindowsAdapter()
    raise NotImplementedError(
        f"Unsupported platform '{platform.system()}'. "
        "Implement a PlatformAdapter subclass in zerogate/adapters/."
    )
