"""Byte-level unlock of a password-protected image (copy only)."""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Any

from ..core.errors import INVALID_ARGS, PROJECT_NOT_FOUND, EngineError
from ..core.fsutil import sha256_file
from .safety import validate_new_output

ROLES = ("edit", "view")


def unlock_image(
    image_path: str | Path,
    output_path: str | Path,
    layout: dict[str, Any],
    *,
    donor_path: str | Path | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Write a copy whose password slots are the empty-slot block.

    The donor, when given, must be an image of the same PMC type compiled
    without a password; its slots are checked against the layout constant.
    Without a donor the layout constant is written, but the tail is left as-is
    and the result is explicitly marked as "for reading, not for upload".
    """
    source = Path(image_path)
    if not source.exists():
        raise EngineError(PROJECT_NOT_FOUND, f"image not found: {source}")
    target = validate_new_output(source, output_path, overwrite=overwrite)
    data = bytearray(source.read_bytes())
    offsets = layout.get("offsets") if isinstance(layout.get("offsets"), dict) else {}
    constant_hex = str(layout.get("no_password_block", "")).replace(" ", "")
    try:
        constant = bytes.fromhex(constant_hex)
    except ValueError as error:
        raise EngineError(INVALID_ARGS, f"layout has invalid no_password_block: {error}") from error
    if len(constant) < 32:
        raise EngineError(INVALID_ARGS, "layout no_password_block must contain 32 bytes")
    slot_offsets: list[tuple[str, int]] = []
    for role in ROLES:
        offset = offsets.get(role)
        if not isinstance(offset, int) or offset < 0 or offset + 32 > len(data):
            raise EngineError(
                INVALID_ARGS,
                f"layout offset for {role} is missing or outside the image",
                details={"offset": offset, "image_size": len(data)},
            )
        slot_offsets.append((role, offset))

    slot_start = min(offset for _role, offset in slot_offsets)
    slot_end = max(offset for _role, offset in slot_offsets) + 32
    tail_offset = layout.get("tail") if isinstance(layout.get("tail"), int) else None
    tail_hex = str(layout.get("no_password_tail", "")).replace(" ", "")
    try:
        tail_constant = bytes.fromhex(tail_hex) if tail_hex else b""
    except ValueError as error:
        raise EngineError(INVALID_ARGS, f"layout has invalid no_password_tail: {error}") from error
    area_end = slot_end
    if tail_offset is not None and tail_offset >= slot_start:
        area_end = max(area_end, tail_offset + (len(tail_constant) or 4))
    if area_end > len(data):
        raise EngineError(
            INVALID_ARGS,
            "layout password area is outside the image",
            details={"area_end": area_end, "image_size": len(data)},
        )

    warnings: list[str] = []
    if donor_path:
        donor = Path(donor_path)
        if not donor.exists():
            raise EngineError(PROJECT_NOT_FOUND, f"donor image not found: {donor}")
        donor_data = donor.read_bytes()
        if len(donor_data) < area_end:
            raise EngineError(INVALID_ARGS, "donor image is smaller than the password area")
        for role, offset in slot_offsets:
            if donor_data[offset : offset + 32] != constant:
                raise EngineError(
                    INVALID_ARGS,
                    f"donor image slot {role} at 0x{offset:X} is not the empty-password block",
                    hint="Compile the donor with /password=0 and use an image of the same PMC type.",
                )
        data[slot_start:area_end] = donor_data[slot_start:area_end]
        patched = area_end - slot_start
        warnings.append(
            f"Donor verified; copied the full {patched}-byte password area "
            f"(2 x 32-byte slots + {patched - 64}-byte tail) from the donor."
        )
    else:
        patched = 0
        for _role, offset in slot_offsets:
            data[offset : offset + 32] = constant[:32]
            patched += 32
        if tail_offset is not None and tail_constant:
            data[tail_offset : tail_offset + len(tail_constant)] = tail_constant
            patched += len(tail_constant)
            warnings.append(
                f"No donor supplied: empty slots and the {len(tail_constant)}-byte tail were written "
                "from the registered empty-password values."
            )
        else:
            warnings.append(
                "No donor supplied and no tail constant is registered: the tail is left unchanged. "
                "The copy is for reading/decompilation; do not upload it to the station without recompilation."
            )

    temp = target.with_name(target.name + f".{secrets.token_hex(3)}.tmp")
    try:
        temp.write_bytes(bytes(data))
        os.replace(temp, target)
    finally:
        if temp.exists():
            temp.unlink(missing_ok=True)

    return {
        "path": str(target),
        "source": str(source),
        "size": len(data),
        "sha256": sha256_file(target),
        "patched_bytes": patched,
        "area": {"start": slot_start, "end": area_end, "size": area_end - slot_start},
        "offsets": {role: offset for role, offset in slot_offsets},
        "donor": str(donor_path) if donor_path else None,
        "warnings": warnings,
    }
