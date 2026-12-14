"""Safety rules for password operations: copies only, no backup folder writes."""

from __future__ import annotations

import re
from pathlib import Path

from ..core.errors import INVALID_ARGS, EngineError

PASSWORD_TEXT = re.compile(r"^[A-Za-z0-9._@#$%&*+\-=/]{1,8}$")  # command-file safe
IMAGE_SUFFIXES = {".000", ".001", ".002", ".003", ".004"}


def validate_password_text(password: str, label: str = "password") -> str:
    if not isinstance(password, str) or not PASSWORD_TEXT.match(password):
        raise EngineError(
            INVALID_ARGS,
            f"{label} must be 1..8 printable ASCII characters without spaces or quotes",
        )
    return password


def validate_new_output(input_path: str | Path, output_path: str | Path, *, overwrite: bool = False) -> Path:
    source = Path(input_path).resolve()
    target = Path(output_path).resolve()
    if source == target:
        raise EngineError(INVALID_ARGS, "the output must be a new file, not the source image")
    if target.exists() and not overwrite:
        raise EngineError(INVALID_ARGS, f"output already exists: {target}")
    if target.suffix.lower() not in IMAGE_SUFFIXES:
        raise EngineError(INVALID_ARGS, "output must use a .000..004 image suffix")
    if not str(target).isascii():
        raise EngineError(
            INVALID_ARGS,
            "LADDER-III batch paths must be ASCII; choose an ASCII output path",
        )
    try:
        target.relative_to(source.parent)
        same_tree = True
    except ValueError:
        same_tree = False
    if same_tree:
        raise EngineError(
            INVALID_ARGS,
            "the output must live outside the source folder: the station backup folder is never written",
            hint="Write the result to a separate working folder, then verify it before any station upload.",
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    return target
