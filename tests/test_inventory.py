"""Tests for ApplicationInventoryManager classification rules."""

import unittest

from zerogate.core.models import ProcessRecord, TrustClassification
from zerogate.engines.inventory_manager import ApplicationInventoryManager


class TestInventoryClassification(unittest.TestCase):
    def test_unknown_is_not_automatically_investigation(self) -> None:
        mgr = ApplicationInventoryManager()
        proc = ProcessRecord(
            pid=101,
            ppid=1,
            name="custom_tool",
            exe_path="/home/user/bin/custom_tool",
            sha256="a" * 64,
        )
        cls, _ = mgr.classify_process(proc)
        self.assertEqual(cls, TrustClassification.UNKNOWN)

    def test_spoofed_system_name_outside_system_dir_flagged(self) -> None:
        mgr = ApplicationInventoryManager()
        proc = ProcessRecord(
            pid=202,
            ppid=1,
            name="sshd",
            exe_path="/home/user/sshd",
            sha256="b" * 64,
        )
        cls, reasons = mgr.classify_process(proc)
        self.assertEqual(cls, TrustClassification.REQUIRES_INVESTIGATION)
        self.assertTrue(any("outside standard system directory" in r for r in reasons))

    def test_temp_directory_execution_flagged(self) -> None:
        mgr = ApplicationInventoryManager()
        proc = ProcessRecord(
            pid=303,
            ppid=10,
            name="helper.exe",
            exe_path="C:\\Users\\test\\AppData\\Local\\Temp\\helper.exe",
            signature_info="pe_authenticode_present",
        )
        cls, _ = mgr.classify_process(proc)
        self.assertEqual(cls, TrustClassification.REQUIRES_INVESTIGATION)

    def test_hash_drift_flagged(self) -> None:
        mgr = ApplicationInventoryManager()
        p1 = ProcessRecord(pid=1, ppid=0, name="app", exe_path="/opt/app/bin", sha256="1" * 64)
        p2 = ProcessRecord(pid=2, ppid=0, name="app", exe_path="/opt/app/bin", sha256="2" * 64)
        mgr.classify_process(p1)
        cls, reasons = mgr.classify_process(p2)
        self.assertEqual(cls, TrustClassification.REQUIRES_INVESTIGATION)
        self.assertTrue(any("SHA-256 hash changed" in r for r in reasons))


if __name__ == "__main__":
    unittest.main()
