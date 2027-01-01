"""Privacy, least-privilege, and safe file-inspection controls for ZEROGATE.

Security guarantees:
- Never executes discovered files.
- Redacts passwords, tokens, API keys, and bearer/auth secrets from command lines.
- Handles permission-denied and disappearing files safely.
- Restricts persisted monitoring data file permissions where supported.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Flags whose next argument is likely a secret
SENSITIVE_FLAG_PREFIXES = (
    "--password",
    "--passwd",
    "--pass",
    "-p=",
    "--token",
    "--access-token",
    "--auth-token",
    "--secret",
    "--api-key",
    "--apikey",
    "--private-key",
    "--client-secret",
    "--bearer",
    "--credentials",
)

SENSITIVE_KEY_VALUE_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key|auth(?:orization)?|bearer|private[_-]?key|cookie|session[_-]?id)"
    r"(\s*[:=]\s*)([^\s\"']+|\"[^\"]*\"|'[^']*')"
)

BEARER_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*")
BASIC_AUTH_URL_RE = re.compile(r"(https?://)([^:\s/@]+):([^@\s]+)@")

MAX_HASH_FILE_BYTES = 100 * 1024 * 1024  # 100 MiB safety cap to avoid IO spikes


def redact_cmdline(cmdline: List[str]) -> Tuple[List[str], bool]:
    """Redact sensitive arguments from a process command line.

    Returns (redacted_args, was_redacted).
    """
    if not cmdline:
        return [], False

    redacted: List[str] = []
    changed = False
    redact_next = False

    for arg in cmdline:
        if redact_next:
            redacted.append("[REDACTED]")
            changed = True
            redact_next = False
            continue

        lower = arg.lower()
        if any(lower == flag or lower.startswith(flag + "=") for flag in SENSITIVE_FLAG_PREFIXES):
            if "=" in arg:
                key, _ = arg.split("=", 1)
                redacted.append(f"{key}=[REDACTED]")
                changed = True
            else:
                redacted.append(arg)
                redact_next = True
            continue

        cleaned = arg
        new_cleaned = SENSITIVE_KEY_VALUE_RE.sub(r"\1\2[REDACTED]", cleaned)
        new_cleaned = BEARER_RE.sub(r"\1[REDACTED]", new_cleaned)
        new_cleaned = BASIC_AUTH_URL_RE.sub(r"\1\2:[REDACTED]@", new_cleaned)
        if new_cleaned != arg:
            changed = True
        redacted.append(new_cleaned)

    return redacted, changed


class FileHashCache:
    """Bounded cache for executable SHA-256 hashes keyed by (path, size, mtime_ns)."""

    def __init__(self, max_entries: int = 2048) -> None:
        self._max_entries = max_entries
        self._cache: Dict[Tuple[str, int, int], str] = {}

    def get_sha256(self, path: Optional[str]) -> Optional[str]:
        return compute_sha256_safe(path, cache=self._cache, max_entries=self._max_entries)


def compute_sha256_safe(
    path: Optional[str],
    cache: Optional[Dict[Tuple[str, int, int], str]] = None,
    max_entries: int = 2048,
) -> Optional[str]:
    """Read-only SHA-256 computation with size cap and permission-denied safety."""
    if not path:
        return None
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > MAX_HASH_FILE_BYTES:
            return None

        key = (path, st.st_size, st.st_mtime_ns)
        if cache is not None and key in cache:
            return cache[key]

        digest = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        hex_digest = digest.hexdigest()

        if cache is not None:
            if len(cache) >= max_entries:
                # Evict oldest inserted entry (dict preserves insertion order in Python 3.7+)
                oldest = next(iter(cache))
                cache.pop(oldest, None)
            cache[key] = hex_digest
        return hex_digest
    except (OSError, PermissionError, ValueError):
        return None


def secure_write_json(path: Path, payload: Any) -> None:
    """Atomically write JSON monitoring data with owner-only permissions where supported."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    data = json.dumps(payload, indent=2, sort_keys=False)

    fd = os.open(
        str(tmp_path),
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
        0o600,
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise

    if os.name == "posix":
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass

    os.replace(tmp_path, path)
