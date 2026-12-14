"""Working copy of a LADDER-III project built from a station ``.000`` image.

The station backup is never modified. Every project gets an engine-owned
working directory::

    <engine home>/projects/<project>/work/
        project.LAD      working project (created from the baseline image)
        baseline.mne     decompiled reference source of that project
        state.json       baseline hash, PMC type, LADDER-III path, timestamps
        backups/<tag>/   project.LAD snapshots taken before a change

All vendor operations run through :class:`fanuc_engine.fanuc.ladder3.Ladder3Runner`
and are decided by the batch log, never by the process exit code.
"""

from __future__ import annotations

import datetime as _dt
import secrets
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..core.config import Config
from ..core.errors import (
    INTERNAL,
    LADDER3_FAILED,
    NEED_USER_INPUT,
    PROJECT_NOT_FOUND,
    UNSUPPORTED_FORMAT,
    EngineError,
)
from ..core.fsutil import atomic_write_json, read_json, sha256_file
from ..core.state import ProjectStore
from ..fanuc.install import Ladder3Install, find_ladder3
from ..fanuc.ladder3 import BatchResult, Ladder3Runner
from ..fanuc.pmtypes import validate_pmc_type


@dataclass
class WorkingProject:
    config: Config
    store: ProjectStore
    project_path: Path
    baseline: Path
    pmc_type: str
    install: Ladder3Install

    @property
    def directory(self) -> Path:
        return self.store.dir_for(self.project_path) / "work"

    @property
    def lad(self) -> Path:
        return self.directory / "project.LAD"

    @property
    def reference_mnemonic(self) -> Path:
        return self.directory / "baseline.mne"

    @property
    def state_path(self) -> Path:
        return self.directory / "state.json"

    @property
    def runner(self) -> Ladder3Runner:
        return Ladder3Runner(self.install, self.config.runs_dir, timeout_s=int(self.config.get("ladder3.timeout_s", 300)))

    # -- creation -----------------------------------------------------------
    @classmethod
    def open(
        cls,
        config: Config,
        store: ProjectStore,
        project_path: Path,
        baseline: Path,
        pmc_type: str | None = None,
    ) -> "WorkingProject":
        if not baseline.exists():
            raise EngineError(PROJECT_NOT_FOUND, f"baseline image not found: {baseline}")
        if baseline.suffix.lower() not in (".000", ".001", ".002", ".003", ".004"):
            raise EngineError(
                UNSUPPORTED_FORMAT,
                f"baseline must be a PMC memory image (.000), got {baseline.name}",
                hint="The working project is created from the station image; a mnemonic export is analysis input only.",
            )
        install = find_ladder3(config.get("ladder3.exe"))
        resolved_type = pmc_type or config.get("ladder3.pmc_type")
        if not resolved_type:
            raise EngineError(
                NEED_USER_INPUT,
                "PMC type is required to create the working project",
                hint="Pass the project's declared PMC type (mnemonic %@0 field 4) or ask the engineer.",
            )
        validate_pmc_type(resolved_type, install.directory)
        instance = cls(
            config=config,
            store=store,
            project_path=project_path,
            baseline=baseline,
            pmc_type=resolved_type,
            install=install,
        )
        instance.ensure()
        return instance

    @classmethod
    def attach(
        cls,
        config: Config,
        store: ProjectStore,
        project_path: Path,
        baseline: Path,
        pmc_type: str,
    ) -> "WorkingProject":
        """Bind a project without ensuring/decompiling a cached working copy.

        Password operations build their own fresh project from the baseline;
        they must not depend on (or fail because of) a stale cache.
        """
        if not baseline.exists():
            raise EngineError(PROJECT_NOT_FOUND, f"baseline image not found: {baseline}")
        install = find_ladder3(config.get("ladder3.exe"))
        validate_pmc_type(pmc_type, install.directory)
        return cls(
            config=config,
            store=store,
            project_path=project_path,
            baseline=baseline,
            pmc_type=pmc_type,
            install=install,
        )

    def state(self) -> dict[str, Any] | None:
        value = read_json(self.state_path, default=None)
        return value if isinstance(value, dict) else None

    def _same_baseline(self, state: dict[str, Any] | None) -> bool:
        if not state or not self.lad.exists() or not self.reference_mnemonic.exists():
            return False
        return state.get("baseline_sha256") == sha256_file(self.baseline)

    def ensure(self) -> dict[str, Any]:
        state = self.state()
        if self._same_baseline(state):
            assert state is not None
            existing_type = str(state.get("pmc_type") or "")
            if existing_type and existing_type != self.pmc_type:
                # Recreating would discard applied changes. The working copy is
                # authoritative once it has changes; otherwise a type change is
                # safe to rebuild.
                if int(state.get("changes_applied") or 0) > 0:
                    self.store.journal(
                        self.project_path,
                        "work.keep_type",
                        {"state_type": existing_type, "requested_type": self.pmc_type},
                    )
                    self.pmc_type = existing_type
                else:
                    state = None
            if state is not None:
                return state
        self.directory.mkdir(parents=True, exist_ok=True)
        result = self.runner.run(
            [
                f'FlNew "{self.lad}" /Pmctype={self.pmc_type} /overwrite',
                f'FlOpen "{self.lad}"',
                f'Import /MemData "{self.baseline}"',
                "DeCompile /sysmerge=2",
                "FlClose",
            ],
            "create-work",
        )
        if not result.ok:
            raise EngineError(
                LADDER3_FAILED,
                "could not create the working project from the baseline image",
                hint="See the batch log; check that the PMC type is correct and the image is complete.",
                details={"log_tail": result.log_text.splitlines()[-15:], "workdir": str(result.workdir)},
            )
        export = self.runner.run(
            [
                f'FlOpen "{self.lad}"',
                f'SrcToMnemonic /mode=1 /file="{self.reference_mnemonic}"',
                "FlClose",
            ],
            "export-reference",
        )
        if not export.ok or not self.reference_mnemonic.exists():
            raise EngineError(
                LADDER3_FAILED,
                "working project created but the reference mnemonic could not be exported",
                details={"log_tail": export.log_text.splitlines()[-15:]},
            )
        state = {
            "project_path": str(self.project_path),
            "baseline": str(self.baseline),
            "baseline_sha256": sha256_file(self.baseline),
            "pmc_type": self.pmc_type,
            "ladder3_exe": str(self.install.exe),
            "created_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "updated_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "reference_mnemonic": str(self.reference_mnemonic),
        }
        atomic_write_json(self.state_path, state)
        self.store.journal(self.project_path, "work.created", {"baseline_sha256": state["baseline_sha256"]})
        return state

    # -- vendor operations --------------------------------------------------
    def compile(self) -> BatchResult:
        result = self.runner.run([f'FlOpen "{self.lad}"', "Compile", "FlClose"], "compile")
        return result

    def merge_and_compile(self, merge_path: Path, symbols_csv: Path | None) -> BatchResult:
        commands = [f'FlOpen "{self.lad}"', f'MnemonicToSrc /file="{merge_path}"']
        if symbols_csv is not None and symbols_csv.exists():
            # /sysmerge=2 lets the CSV comment override an existing (inline) one.
            commands.append(f'Import /ExtSym /sysmerge=2 "{symbols_csv}"')
        commands += ["Compile", "FlClose"]
        return self.runner.run(commands, "merge-compile", timeout_s=600)

    def export_memdata(self, memdata: Path) -> BatchResult:
        return self.runner.run(
            [f'FlOpen "{self.lad}"', f'Export /MemData "{memdata}"', "FlClose"],
            "export-memdata",
        )

    def decompile_image(self, image: Path, mnemonic: Path, *, label: str = "verify") -> BatchResult:
        """Verification route from the exported image (the documented one)."""
        verify_lad = mnemonic.parent / f"{label}-{secrets.token_hex(2)}.LAD"
        return self.runner.run(
            [
                f'FlNew "{verify_lad}" /Pmctype={self.pmc_type} /overwrite',
                f'FlOpen "{verify_lad}"',
                f'Import /MemData "{image}"',
                "DeCompile /sysmerge=2",
                f'SrcToMnemonic /datatype=0 /mode=1 /file="{mnemonic}"',
                "FlClose",
            ],
            label,
            timeout_s=600,
        )

    # -- backup / rollback --------------------------------------------------
    def backup(self, tag: str | None = None) -> Path:
        label = tag or _dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)
        target = self.directory / "backups" / label
        target.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.lad, target / "project.LAD")
        if self.state_path.exists():
            shutil.copyfile(self.state_path, target / "state.json")
        return target

    def restore(self, backup: Path) -> None:
        candidate = backup / "project.LAD"
        if not candidate.exists():
            raise EngineError(INTERNAL, f"backup has no project.LAD: {backup}")
        shutil.copyfile(candidate, self.lad)

    def errorlog(self):
        from ..fanuc.ladder3 import parse_errorlog

        return parse_errorlog(self.directory / "ERRORLOG.TXT")
