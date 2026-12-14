"""LADDER-III PMC type table (``FL00000.TBL``).

``FlNew /Pmctype=<type>`` accepts the exact strings the vendor table lists.
The table is read from the installation, so the engine validates a project's
declared PMC type instead of guessing one.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..core.errors import LADDER3_NOT_FOUND, NEED_USER_INPUT, EngineError

TYPE_RE = re.compile(r"\b\d{2}i-[A-Z] PMC(?:/[A-Z])?(?:\([A-Za-z0-9,]+\))?")
GENERIC_RE = re.compile(r"\b(?:PMCSB\d?|PMC-[A-Z0-9]+|0i-[A-Z] PMC(?:\([^)]*\))?)\b")


def _strings(data: bytes) -> list[str]:
    """Split a binary table into printable runs."""
    runs: list[str] = []
    current: list[str] = []
    for byte in data:
        if 32 <= byte < 127:
            current.append(chr(byte))
        else:
            if len(current) >= 6:
                runs.append("".join(current))
            current = []
    if len(current) >= 6:
        runs.append("".join(current))
    return runs


def load_pmc_types(install_directory: str | Path) -> list[str]:
    table = Path(install_directory) / "FL00000.TBL"
    if not table.exists():
        raise EngineError(
            LADDER3_NOT_FOUND,
            f"PMC type table not found: {table}",
            hint="The LADDER-III installation is incomplete; reinstall it or set ladder3.exe explicitly.",
        )
    found: set[str] = set()
    for run in _strings(table.read_bytes()):
        for match in TYPE_RE.findall(run):
            found.add(match.strip())
        for match in GENERIC_RE.findall(run):
            found.add(match.strip())
    return sorted(found)


# LADDER-III accepts both canonical memory variants (31i-A PMC(MEM-B,EXT)) and
# marketing names used by older/0i families (0i Mate-D PMC/L); FlNew is the
# final authority, so the shape check only rejects obviously wrong strings.
TYPE_SHAPE = re.compile(r"^\d{1,2}i[- ][^\n]*PMC[^\n]*$")


def validate_pmc_type(pmc_type: str | None, install_directory: str | Path) -> dict[str, Any]:
    """Check a PMC type string.

    ``FL00000.TBL`` is the UI selection table and is not complete: the vendor
    executable also accepts canonical memory variants such as
    ``31i-A PMC(MEM-B,EXT)`` that the table does not list (verified: ``FlNew``
    completed with that exact string). The table entry is therefore advisory;
    an unknown shape is rejected, and a known unknown is reported as a warning.
    The real authority is the ``FlNew`` batch log.
    """
    types = load_pmc_types(install_directory)
    if not pmc_type:
        raise EngineError(
            NEED_USER_INPUT,
            "the project does not declare a PMC type",
            hint="Export the mnemonic source (%@0 field 4) or tell the engine the exact PMC type.",
        )
    normalized = pmc_type.strip()
    if normalized in types:
        return {"pmc_type": normalized, "valid": True, "table_match": True, "table_entries": len(types)}
    if TYPE_SHAPE.match(normalized):
        return {
            "pmc_type": normalized,
            "valid": True,
            "table_match": False,
            "table_entries": len(types),
            "warning": (
                f"{normalized!r} is not listed in FL00000.TBL; LADDER-III accepts some canonical "
                "memory variants that the table omits, so FlNew is the final check."
            ),
        }
    close = [candidate for candidate in types if normalized.split("(")[0] in candidate][:20]
    raise EngineError(
        NEED_USER_INPUT,
        f"PMC type {normalized!r} has an unexpected shape",
        hint=(
            "Use the exact string printed by LADDER-III, for example '31i-A PMC(MEM-B,EXT)' "
            "or '0i Mate-D PMC/L'."
        ),
        details={"candidates": close},
    )
