"""Locate and describe the installed FANUC LADDER-III.

LADDER-III has no SDK; its only automation surface is the vendor batch mode
``Fladder.exe /cmdfile=... /cmdlog=...``. Everything the engine does with the
vendor tool is anchored on this installation, and the working directory of the
child process must be the installation folder because the executable loads its
DLL tables relative to itself.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from ..core.errors import LADDER3_NOT_FOUND, EngineError

STANDARD_LOCATIONS = (
    r"C:\Program Files (x86)\FANUC PMC Programmer\FANUC LADDER-3\Fladder.exe",
    r"C:\Program Files\FANUC PMC Programmer\FANUC LADDER-3\Fladder.exe",
    r"C:\FANUC PMC Programmer\FANUC LADDER-3\Fladder.exe",
)


@dataclass
class Ladder3Install:
    exe: Path
    directory: Path
    exists: bool
    files: int = 0
    tables: int = 0
    dlls: int = 0
    readme_head: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ascii_path_ok(self) -> bool:
        try:
            str(self.exe).encode("ascii")
            return True
        except UnicodeEncodeError:
            return False

    def to_dict(self) -> dict[str, object]:
        return {
            "exe": str(self.exe),
            "directory": str(self.directory),
            "exists": self.exists,
            "files": self.files,
            "tables": self.tables,
            "dlls": self.dlls,
            "readme_head": self.readme_head,
            "ascii_path_ok": self.ascii_path_ok,
            "warnings": self.warnings,
        }


def _read_readme_head(directory: Path, limit: int = 12) -> list[str]:
    for name in ("README.TXT", "READMEG.TXT"):
        candidate = directory / name
        if not candidate.exists():
            continue
        try:
            data = candidate.read_bytes()[:4096]
            text = data.decode("cp1251", errors="replace")
        except OSError:
            continue
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        return lines[:limit]
    return []


def describe(exe: str | Path, *, read_readme: bool = True) -> Ladder3Install:
    path = Path(str(exe))
    if not path.exists():
        raise EngineError(
            LADDER3_NOT_FOUND,
            f"FANUC LADDER-III executable not found: {path}",
            hint="Install FANUC LADDER-III or set ladder3.exe in the engine configuration.",
        )
    directory = path.parent
    tables = dlls = files = 0
    try:
        for child in directory.iterdir():
            files += 1
            name = child.name.upper()
            if name.startswith("FL") and name.endswith(".TBL"):
                tables += 1
            elif name.endswith(".DLL"):
                dlls += 1
    except OSError:
        pass
    info = Ladder3Install(
        exe=path,
        directory=directory,
        exists=True,
        files=files,
        tables=tables,
        dlls=dlls,
        readme_head=_read_readme_head(directory) if read_readme else [],
    )
    if not info.ascii_path_ok:
        info.warnings.append(
            "LADDER-III path contains non-ASCII characters; FANUC batch mode is known to fail on such paths."
        )
    return info


def find_ladder3(configured: str | None = None) -> Ladder3Install:
    """Resolve the installation: explicit config first, then the standard folders."""
    candidates: list[str] = []
    if configured:
        candidates.append(configured)
    env = os.environ.get("FANUC_LADDER3_EXE")
    if env:
        candidates.append(env)
    candidates.extend(STANDARD_LOCATIONS)
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return describe(candidate)
    raise EngineError(
        LADDER3_NOT_FOUND,
        "FANUC LADDER-III installation was not found",
        hint="Checked the configured path, FANUC_LADDER3_EXE and the standard Program Files locations.",
        details={"checked": candidates},
    )
