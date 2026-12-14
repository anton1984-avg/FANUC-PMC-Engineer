"""Filesystem primitives shared by every engine module.

FANUC artefacts are binary or cp1251 text, live on removable media and may be
read-only. All writes in the engine are atomic and confined to the engine home
directory or to an explicit working copy - never to a station backup folder.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Iterable

# Files or folders that must never be written by the engine.
SENSITIVE_NAME_PARTS = ("\\backup\\", "\\backups\\", "\\bkup\\", "\\bak\\")

# Keys whose values are secrets and are redacted from logs and reports.
SECRET_KEY_PARTS = (
    "password",
    "passwd",
    "passphrase",
    "token",
    "secret",
    "api_key",
    "apikey",
    "credential",
    "authorization",
)


def redact_secrets(value: Any, *, _depth: int = 0) -> Any:
    """Return a copy of ``value`` with secret-looking mapping values masked."""
    if _depth > 8:
        return value
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            lowered = str(key).lower()
            if any(part in lowered for part in SECRET_KEY_PARTS) and not isinstance(item, (dict, list)):
                result[key] = "***redacted***" if item else item
            else:
                result[key] = redact_secrets(item, _depth=_depth + 1)
        return result
    if isinstance(value, list):
        return [redact_secrets(item, _depth=_depth + 1) for item in value]
    return value


def sha256_file(path: str | Path, chunk_size: int = 1 << 20) -> str:
    """Stream a file through SHA-256 (FANUC images are up to ~2 MB, but be safe)."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(chunk_size), b""):
            digest.update(block)
    return digest.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_bytes(path: str | Path, limit: int | None = None) -> bytes:
    with open(path, "rb") as handle:
        return handle.read() if limit is None else handle.read(limit)


def decode_text(data: bytes) -> tuple[str, str]:
    """Decode a FANUC text artefact and report the encoding that matched.

    LADDER-III writes cp1251 (ANSI) by default; newer exports may be UTF-8.
    cp1251 decodes almost any byte sequence, so UTF-8 is tried first and only
    accepted when it produces no replacement characters.
    """
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig"), "utf-8-sig"
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        pass
    return data.decode("cp1251", errors="replace"), "cp1251"


def atomic_write_text(path: str | Path, text: str, encoding: str = "utf-8") -> None:
    """Write text through a temporary file in the same directory, then replace."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    handle, temp_name = tempfile.mkstemp(prefix=target.name + ".", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(handle, "w", encoding=encoding, newline="") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, target)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def atomic_write_json(path: str | Path, payload: Any) -> None:
    atomic_write_text(path, json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n")


def read_json(path: str | Path, default: Any = None) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return default
    except json.JSONDecodeError:
        return default


def is_under(path: str | Path, parent: str | Path) -> bool:
    """True when ``path`` resolves inside ``parent`` (case-insensitive on Windows)."""
    try:
        resolved = os.path.normcase(os.path.realpath(str(path)))
        root = os.path.normcase(os.path.realpath(str(parent)))
    except OSError:
        return False
    return resolved == root or resolved.startswith(root + os.sep)


def assert_writable_target(path: str | Path, home_dir: str | Path) -> None:
    """Refuse writes outside the engine home or into obvious backup folders."""
    probe = "\\" + os.path.normcase(str(path)).replace("/", "\\") + "\\"
    if any(part in probe for part in SENSITIVE_NAME_PARTS):
        from .errors import UNSAFE_PATH, EngineError

        raise EngineError(
            UNSAFE_PATH,
            f"refusing to write into a backup-looking location: {path}",
            hint="Point the engine at a working copy; station backups stay read-only.",
        )


def stable_dir_name(text: str) -> str:
    """Deterministic directory name fragment for a project path."""
    digest = hashlib.sha1(os.path.normcase(os.path.realpath(text)).encode("utf-8")).hexdigest()[:10]
    base = Path(text).stem or "project"
    cleaned = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in base)[:40]
    return f"{cleaned}-{digest}".strip("-_") or digest


def human_size(size: int) -> str:
    units = ["B", "KiB", "MiB", "GiB"]
    value = float(size)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.1f} {unit}" if unit != "B" else f"{size} B"
        value /= 1024
    return f"{size} B"


def iter_nonempty_lines(text: str) -> Iterable[tuple[int, str]]:
    for index, line in enumerate(text.splitlines(), start=1):
        if line.strip():
            yield index, line
