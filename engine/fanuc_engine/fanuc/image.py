"""FANUC PMC memory images (``*.000``) and LADDER-III projects (``*.LAD``).

The ``.000`` file is the vendor's memory-card image: a binary blob whose size
equals the ladder memory of that PMC model, starting with the ASCII magic
``FANUCROM``. It is the format the CNC writes/reads through PMC -> LADDER ->
WRITE/READ and the format the BOOT monitor expects on the card as ``PMC1.000``.

The ``.LAD`` file is a proprietary project; the engine never parses or edits it
directly, it only hands it to LADDER-III batch mode.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..core.errors import UNSUPPORTED_FORMAT, EngineError
from ..core.fsutil import human_size, sha256_file

MEM_DATA_MAGIC = b"FANUCROM"

# Sizes observed in the field. A size match is evidence, never proof of a model.
KNOWN_IMAGE_SIZES: dict[int, str] = {
    1048704: "observed on 31i-A PMC(MEM-B,EXT)",
}


def _printable_head(data: bytes) -> str:
    return "".join(chr(byte) if 32 <= byte < 127 else "." for byte in data)


def inspect_memdata(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    stat = target.stat()
    with open(target, "rb") as handle:
        head = handle.read(64)
    magic_ok = head.startswith(MEM_DATA_MAGIC)
    if not magic_ok:
        raise EngineError(
            UNSUPPORTED_FORMAT,
            f"{target.name} does not start with the FANUC memory-image magic 'FANUCROM'",
            hint="A station PMC backup is a binary .000 image with the FANUCROM header; a text export is handled separately.",
            details={"first_bytes_hex": head[:16].hex(), "size": stat.st_size},
        )
    warnings: list[str] = []
    known = KNOWN_IMAGE_SIZES.get(stat.st_size)
    if known is None:
        warnings.append(
            "Image size is not one of the sizes observed so far; the PMC memory model cannot be derived from the size alone."
        )
    return {
        "kind": "memdata",
        "format": "FANUC PMC memory-card image",
        "path": str(target),
        "size": stat.st_size,
        "size_human": human_size(stat.st_size),
        "sha256": sha256_file(target),
        "magic": MEM_DATA_MAGIC.decode("ascii"),
        "magic_ok": magic_ok,
        "header_ascii": _printable_head(head),
        "known_size_note": known,
        "expected_station_filename": "PMC1.000",
        "parsed": False,
        "parse_note": (
            "The image is a compiled PMC object. LADDER-III decompiles it into mnemonic source "
            "(Import /MemData + DeCompile /sysmerge=2); the engine does not reverse-engineer it."
        ),
        "warnings": warnings,
    }


def inspect_lad(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    stat = target.stat()
    with open(target, "rb") as handle:
        head = handle.read(32)
    return {
        "kind": "lad",
        "format": "FANUC LADDER-III project (proprietary)",
        "path": str(target),
        "size": stat.st_size,
        "size_human": human_size(stat.st_size),
        "sha256": sha256_file(target),
        "first_bytes_hex": head.hex(),
        "parsed": False,
        "parse_note": (
            "Proprietary container. The engine only opens it through LADDER-III batch mode "
            "(FlOpen); never parse or patch the bytes directly."
        ),
        "warnings": [],
    }


def inspect_any(path: str | Path, kind: str) -> dict[str, Any]:
    if kind == "memdata":
        return inspect_memdata(path)
    if kind == "lad":
        return inspect_lad(path)
    raise EngineError(
        UNSUPPORTED_FORMAT,
        f"{kind} is not a binary project artefact",
        hint="Use the mnemonic analysis path for text exports.",
    )
