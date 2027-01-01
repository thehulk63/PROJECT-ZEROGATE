"""Tests for Linux /proc inspection, startup parsers, and native collectors."""

import tempfile
import unittest
from pathlib import Path

from zerogate.adapters.linux import (
    LinuxAdapter,
    LinuxAuditLogCollector,
    determine_linux_privilege,
    parse_crontab_lines,
    parse_desktop_file,
    parse_proc_status,
    parse_systemd_unit_exec,
)
from zerogate.core.models import ProcessEvent


class TestLinuxAdapter(unittest.TestCase):
    def test_proc_status_and_privilege(self) -> None:
        status_text = "Name:\tsshd\nUid:\t0\t0\t0\t0\nCapEff:\t000001ffffffffff\n"
        parsed = parse_proc_status(status_text)
        self.assertEqual(parsed["Name"], "sshd")
        self.assertEqual(determine_linux_privilege(parsed), "root")

        user_status = parse_proc_status("Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000000\n")
        self.assertEqual(determine_linux_privilege(user_status), "standard_user")

    def test_mock_proc_tree_enrichment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root = Path(tmp) / "proc"
            pdir = proc_root / "4242"
            pdir.mkdir(parents=True)
            (pdir / "status").write_text("Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0\n", encoding="utf-8")
            (pdir / "stat").write_text("4242 (worker) S 1 4242 4242 0 -1 0 0 0 0 0", encoding="utf-8")
            (pdir / "environ").write_bytes(b"PATH=/usr/bin\x00HOME=/home/user\x00")
            (pdir / "maps").write_text(
                "7f00-7f01 r-xp 0000 08:01 1 /lib/x86_64-linux-gnu/libc.so.6\n",
                encoding="utf-8",
            )

            adapter = LinuxAdapter(proc_root=str(proc_root))
            meta = adapter.enrich_process(4242, None)
            self.assertEqual(meta["privilege_level"], "standard_user")
            self.assertFalse(meta["has_visible_ui"])
            self.assertTrue(meta["is_background"])
            self.assertEqual(meta["loaded_libraries_count"], 1)

    def test_desktop_cron_and_systemd_parsers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            desktop = Path(tmp) / "agent.desktop"
            desktop.write_text(
                "[Desktop Entry]\nName=Sync Agent\nExec=/usr/bin/sync-agent --daemon\nHidden=false\n",
                encoding="utf-8",
            )
            entry = parse_desktop_file(desktop, user="alice")
            self.assertIsNotNone(entry)
            self.assertEqual(entry.name, "Sync Agent")
            self.assertTrue(entry.enabled)

            cron_entries = parse_crontab_lines(
                "@reboot root /usr/local/bin/backup.sh\n*/5 * * * * nobody /usr/bin/check\n",
                "/etc/crontab",
                has_user_field=True,
            )
            self.assertEqual(len(cron_entries), 2)
            self.assertEqual(cron_entries[0].user, "root")

            unit = Path(tmp) / "demo.service"
            unit.write_text("[Service]\nExecStart=-/usr/bin/demo --serve\n", encoding="utf-8")
            self.assertEqual(parse_systemd_unit_exec(unit), "/usr/bin/demo --serve")

    def test_audit_log_line_parser(self) -> None:
        events: list[ProcessEvent] = []
        col = LinuxAuditLogCollector()
        col._emit = events.append
        col._parse_line(
            'type=SYSCALL msg=audit(1700000000.123:45): arch=c000003e syscall=59 success=yes ppid=100 pid=200 comm="python3" exe="/usr/bin/python3"'
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].pid, 200)
        self.assertEqual(events[0].ppid, 100)
        self.assertEqual(events[0].process_name, "python3")


if __name__ == "__main__":
    unittest.main()
