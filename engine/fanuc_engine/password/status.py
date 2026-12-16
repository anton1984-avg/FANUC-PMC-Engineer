"""Read-only password status of a PMC memory image."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..core.errors import INVALID_ARGS, PROJECT_NOT_FOUND, EngineError
from ..core.fsutil import human_size, sha256_file
from .codec import NO_PW_BLOCK, BasisError, decode_edit_differential, decode_password, load_basis
from .safety import IMAGE_SUFFIXES

LAYOUTS_FILE = Path(__file__).with_name("layouts.json")
ROLES = (("edit", "view+edit"), ("view", "view only"))


def load_layouts(layout_file: str | Path | None = None) -> dict[str, dict[str, Any]]:
    target = Path(layout_file) if layout_file else LAYOUTS_FILE
    payload = json.loads(target.read_text(encoding="utf-8"))
    layouts = payload.get("layouts") if isinstance(payload, dict) else None
    if not isinstance(layouts, dict):
        raise EngineError(INVALID_ARGS, f"{target} has no layouts object")
    return {str(name): dict(value) for name, value in layouts.items() if isinstance(value, dict)}


def select_layout(
    layouts: dict[str, dict[str, Any]],
    *,
    pmc_type: str | None = None,
    layout_name: str | None = None,
) -> tuple[str, dict[str, Any]] | None:
    if layout_name:
        for name, layout in layouts.items():
            if name.casefold() == layout_name.casefold() or str(layout.get("pmc_type", "")).casefold() == layout_name.casefold():
                return name, layout
        return None
    if pmc_type:
        wanted = pmc_type.casefold().strip()
        for name, layout in layouts.items():
            declared = str(layout.get("pmc_type", name)).casefold().strip()
            if declared == wanted or name.casefold() == wanted:
                return name, layout
    return None


def _slot_bytes(layout: dict[str, Any]) -> bytes:
    value = str(layout.get("no_password_block", "")).replace(" ", "")
    try:
        block = bytes.fromhex(value)
    except ValueError as error:
        raise EngineError(INVALID_ARGS, f"layout has invalid no_password_block: {error}") from error
    if len(block) < 16:
        raise EngineError(INVALID_ARGS, "layout no_password_block must be at least 16 bytes")
    return block


def inspect_password(
    path: str | Path,
    *,
    pmc_type: str | None = None,
    layout_name: str | None = None,
    layout_file: str | Path | None = None,
    basis_path: str | Path | None = None,
) -> dict[str, Any]:
    image = Path(path)
    if not image.exists():
        raise EngineError(PROJECT_NOT_FOUND, f"image not found: {image}")
    if image.suffix.lower() not in IMAGE_SUFFIXES:
        raise EngineError(INVALID_ARGS, "password status is implemented for .000..004 PMC memory images")
    data = image.read_bytes()
    result: dict[str, Any] = {
        "path": str(image),
        "size": len(data),
        "size_human": human_size(len(data)),
        "sha256": sha256_file(image),
        "pmc_type": pmc_type,
        "layout": None,
        "slots": [],
        "state": "unknown_layout",
        "decoded": {},
        "warnings": [],
    }
    layouts = load_layouts(layout_file)
    selected = select_layout(layouts, pmc_type=pmc_type, layout_name=layout_name)
    if selected is None:
        # Do not guess: show whether the known empty-slot constant appears anywhere.
        candidates = []
        start = 0
        while True:
            index = data.find(NO_PW_BLOCK[:16], start)
            if index < 0:
                break
            candidates.append(index)
            start = index + 1
            if len(candidates) >= 20:
                break
        result["empty_block_candidates"] = candidates
        result["warnings"].append(
            "No verified password layout is registered for this PMC type. "
            "Reading/removing bytes is not attempted; use the compile route for set/remove, "
            "or calibrate a layout+basis for this type."
        )
        return result

    name, layout = selected
    result["layout"] = {
        "name": name,
        "source": layout.get("source", "registered"),
        "offsets": layout.get("offsets"),
        "tail": layout.get("tail"),
    }
    no_pw = _slot_bytes(layout)
    offsets = layout.get("offsets") if isinstance(layout.get("offsets"), dict) else {}
    basis = None
    basis_error = None
    chosen_basis = basis_path or layout.get("basis_file")
    if chosen_basis:
        candidate = Path(chosen_basis)
        if not candidate.is_absolute():
            base_dir = Path(layout_file).parent if layout_file else Path(__file__).parent
            candidate = base_dir / candidate
        try:
            basis = load_basis(candidate)
        except (OSError, BasisError, ValueError) as error:
            basis_error = str(error)
    any_set = False
    any_unreadable = False
    for key, label in ROLES:
        offset = offsets.get(key)
        if not isinstance(offset, int) or offset < 0 or offset + 32 > len(data):
            result["warnings"].append(f"layout offset for {key} is missing or outside the image")
            continue
        block = data[offset : offset + 32]
        slot: dict[str, Any] = {
            "role": key,
            "label": label,
            "offset": offset,
            "offset_hex": f"0x{offset:X}",
            "preview": block[:16].hex(),
            "state": "not_set",
        }
        if block[: len(no_pw)] == no_pw[: len(block)]:
            slot["state"] = "not_set"
        else:
            any_set = True
            if basis is not None:
                password = decode_password(block[:16], basis)
                if password is None:
                    slot["state"] = "unreadable"
                    any_unreadable = True
                else:
                    slot["state"] = "decoded"
                    slot["password"] = password
                    slot["method"] = "gf2_basis"
                    result["decoded"][key] = password
            elif key == "edit" and offset == 0x22C:
                # Verified differential-XOR fallback for the 0i-family edit slot.
                password = decode_edit_differential(block[:16])
                if password is None:
                    slot["state"] = "set_unreadable"
                    any_unreadable = True
                else:
                    slot["state"] = "decoded"
                    slot["password"] = password
                    slot["method"] = "differential_xor"
                    result["decoded"][key] = password
            else:
                slot["state"] = "set_unreadable"
                any_unreadable = True
        result["slots"].append(slot)
    if basis_error:
        result["warnings"].append(f"basis could not be loaded: {basis_error}")
    result["basis_loaded"] = basis is not None
    if basis is not None and any_set and not result["decoded"]:
        result["basis_mismatch"] = True
        result["warnings"].append(
            "A basis was loaded, but the slot does not solve with it. This means a wrong basis "
            "(base block, vector order/bit numbering) or a wrong layout for this PMC type; "
            "the password is not guessed."
        )
    if not result["decoded"] and any_set and basis is None:
        result["warnings"].append(
            "The slot is not empty, but it can only be decoded with a calibrated basis for this PMC type. "
            "No password is guessed."
        )
    if any_set and result["decoded"]:
        result["state"] = "protected_decoded"
    elif any_set and result.get("basis_mismatch"):
        result["state"] = "protected_basis_mismatch"
    elif any_set:
        result["state"] = "protected_unreadable"
    else:
        result["state"] = "unprotected"
    result["warnings"].append(
        "Removing protection in a file does not remove it on the machine; the station keeps its own PMC protection."
    )
    return result
