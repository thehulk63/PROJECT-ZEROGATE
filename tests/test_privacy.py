"""Tests for privacy redaction and safe read-only hashing."""

import tempfile
import unittest
from pathlib import Path

from zerogate.core.privacy import compute_sha256_safe, redact_cmdline


class TestPrivacyControls(unittest.TestCase):
    def test_redacts_sensitive_flags_and_urls(self) -> None:
        raw = [
            "python",
            "app.py",
            "--password",
            "SuperSecret123",
            "--token=abc.def.ghi",
            "API_KEY=my-key-999",
            "https://alice:mypass@example.com/repo",
        ]
        redacted, changed = redact_cmdline(raw)
        self.assertTrue(changed)
        joined = " ".join(redacted)
        self.assertNotIn("SuperSecret123", joined)
        self.assertNotIn("abc.def.ghi", joined)
        self.assertNotIn("my-key-999", joined)
        self.assertNotIn("mypass", joined)
        self.assertIn("[REDACTED]", joined)

    def test_safe_hash_and_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sample.bin"
            p.write_bytes(b"zerogate-test-binary")
            digest = compute_sha256_safe(str(p))
            self.assertIsNotNone(digest)
            self.assertEqual(len(digest), 64)
            self.assertIsNone(compute_sha256_safe(str(Path(tmp) / "does_not_exist")))


if __name__ == "__main__":
    unittest.main()
