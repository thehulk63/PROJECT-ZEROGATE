"""5. Application Inventory Manager.

Maintains a persistent application inventory and classifies applications into:
- known_system
- known_third_party
- verified
- unknown
- requires_investigation

Design principles:
- Unknown does NOT automatically mean malicious.
- Never trust an application solely because its name, path, or signature appears familiar.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from zerogate.core.models import (
    InventoryEntry,
    ProcessRecord,
    TrustClassification,
    utc_now_iso,
)
from zerogate.engines.event_collector import UNUSUAL_PARENT_CHILDREN

LINUX_SYSTEM_PREFIXES = (
    "/usr/bin/",
    "/usr/sbin/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/usr/lib/",
    "/usr/libexec/",
)

WINDOWS_SYSTEM_PREFIXES = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\windows\\",
)

WINDOWS_THIRD_PARTY_PREFIXES = (
    "c:\\program files\\",
    "c:\\program files (x86)\\",
)

TEMP_OR_STAGING_MARKERS = (
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
)

SYSTEM_BINARY_NAMES: Set[str] = {
    "systemd",
    "init",
    "sshd",
    "cron",
    "dbus-daemon",
    "journald",
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "services.exe",
    "explorer.exe",
    "wininit.exe",
}


class ApplicationInventoryManager:
    """Classifies discovered processes and maintains the application inventory."""

    def __init__(self) -> None:
        self._inventory: Dict[str, InventoryEntry] = {}
        self._path_hashes: Dict[str, str] = {}

    def classify_process(self, proc: ProcessRecord) -> Tuple[TrustClassification, List[str]]:
        """Multi-factor classification that never trusts name, path, or signature alone."""
        reasons: List[str] = []
        exe_lower = (proc.exe_path or "").lower()
        name_lower = proc.name.lower()

        # 1. Flag suspicious / investigation-worthy indicators first
        if exe_lower and any(marker in exe_lower for marker in TEMP_OR_STAGING_MARKERS):
            reasons.append("Executed from temporary or shared-memory staging directory")

        if name_lower in SYSTEM_BINARY_NAMES and exe_lower:
            in_sys_dir = exe_lower.startswith(LINUX_SYSTEM_PREFIXES) or exe_lower.startswith(
                WINDOWS_SYSTEM_PREFIXES
            )
            if not in_sys_dir:
                reasons.append(
                    f"System binary name '{proc.name}' executing outside standard system directory"
                )

        if proc.exe_path and proc.sha256:
            prev_hash = self._path_hashes.get(proc.exe_path)
            if prev_hash and prev_hash != proc.sha256:
                reasons.append("Executable SHA-256 hash changed on disk since previous observation")
            self._path_hashes[proc.exe_path] = proc.sha256

        parent_lower = (proc.parent_name or "").lower()
        if parent_lower in UNUSUAL_PARENT_CHILDREN and name_lower in UNUSUAL_PARENT_CHILDREN[parent_lower]:
            reasons.append(f"Unusual parent-child execution: {proc.parent_name} -> {proc.name}")

        if reasons:
            return TrustClassification.REQUIRES_INVESTIGATION, reasons

        # 2. Multi-factor trust checks (requires path + OS package/signature verification)
        has_verified_sig_or_pkg = bool(
            proc.signature_info
            and (
                proc.signature_info.startswith("package:")
                or proc.signature_info == "pe_authenticode_present"
            )
        )

        in_system_path = exe_lower.startswith(LINUX_SYSTEM_PREFIXES) or exe_lower.startswith(
            WINDOWS_SYSTEM_PREFIXES
        )
        in_third_party_path = exe_lower.startswith(WINDOWS_THIRD_PARTY_PREFIXES) or (
            exe_lower.startswith("/opt/")
        )

        if in_system_path and has_verified_sig_or_pkg:
            return TrustClassification.KNOWN_SYSTEM, [
                "Located in OS system directory with package/signature verification"
            ]

        if in_third_party_path and has_verified_sig_or_pkg:
            return TrustClassification.KNOWN_THIRD_PARTY, [
                "Located in standard application directory with package/signature verification"
            ]

        if has_verified_sig_or_pkg:
            return TrustClassification.VERIFIED, [
                f"Verified via {proc.signature_info}; path is non-standard"
            ]

        # 3. Default: Unknown (never treated as malicious automatically)
        if not proc.exe_path:
            reasons.append("Executable path unavailable (kernel thread or insufficient permissions)")
        else:
            reasons.append("Unverified or unrecognized executable (unknown does not imply malicious)")
        return TrustClassification.UNKNOWN, reasons

    def update_from_processes(self, processes: Dict[int, ProcessRecord]) -> List[InventoryEntry]:
        """Classify all running processes and update the aggregated inventory."""
        now = utc_now_iso()
        # Reset active PIDs before repopulating
        for entry in self._inventory.values():
            entry.active_pids = []

        for pid, proc in processes.items():
            classification, reasons = self.classify_process(proc)
            proc.classification = classification
            proc.investigation_reasons = reasons

            app_key = self._make_app_key(proc)
            existing = self._inventory.get(app_key)
            if existing is None:
                self._inventory[app_key] = InventoryEntry(
                    app_key=app_key,
                    name=proc.name,
                    exe_path=proc.exe_path,
                    sha256=proc.sha256,
                    classification=classification,
                    first_seen=now,
                    last_seen=now,
                    seen_count=1,
                    active_pids=[pid],
                    signature_info=proc.signature_info,
                    ownership=proc.ownership,
                    reasons=reasons,
                )
            else:
                existing.last_seen = now
                existing.seen_count += 1
                existing.active_pids.append(pid)
                existing.classification = classification
                existing.reasons = reasons
                if proc.sha256:
                    existing.sha256 = proc.sha256

        return list(self._inventory.values())

    def get_inventory(self) -> List[InventoryEntry]:
        return list(self._inventory.values())

    @staticmethod
    def _make_app_key(proc: ProcessRecord) -> str:
        if proc.exe_path and proc.sha256:
            return f"{proc.exe_path}::{proc.sha256[:16]}"
        if proc.exe_path:
            return proc.exe_path
        return f"name:{proc.name}"
