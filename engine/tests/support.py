"""Shared test helpers (TEST DATA only - no station project is touched)."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ENGINE_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
SAMPLE_MNEMONIC = FIXTURES / "TESTDATA_SAMPLE.mne"


def ensure_import_path() -> None:
    root = str(ENGINE_ROOT)
    if root not in sys.path:
        sys.path.insert(0, root)


def make_memdata(path: Path, size: int = 4096) -> Path:
    """Create a synthetic FANUCROM image (TEST DATA, never a real project)."""
    header = b"FANUCROM" + b" " * (64 - len(b"FANUCROM"))
    body = b"\x00" * max(0, size - len(header))
    path.write_bytes(header + body)
    return path


class TempHome(unittest.TestCase):
    """Base class giving every test an isolated engine home and cwd."""

    def setUp(self) -> None:  # noqa: D401 - unittest lifecycle
        ensure_import_path()
        self._temp = tempfile.TemporaryDirectory(prefix="fanuc-engine-test-")
        self.home = Path(self._temp.name) / "home"
        self.work = Path(self._temp.name) / "work"
        self.work.mkdir(parents=True, exist_ok=True)
        self._old_home = os.environ.get("FANUC_ENGINE_HOME")
        os.environ["FANUC_ENGINE_HOME"] = str(self.home)

    def tearDown(self) -> None:
        if self._old_home is None:
            os.environ.pop("FANUC_ENGINE_HOME", None)
        else:
            os.environ["FANUC_ENGINE_HOME"] = self._old_home
        self._temp.cleanup()

    def config(self):
        from fanuc_engine.core.config import Config

        return Config.load()

    def context(self):
        from fanuc_engine.core.logging import Logger
        from fanuc_engine.core.state import ProjectStore
        from fanuc_engine.tools.handlers import CallContext

        config = self.config()
        return CallContext(
            config=config,
            logger=Logger(config.logs_dir),
            store=ProjectStore(config),
            cwd=str(self.work),
        )

    def copy_fixture(self, name: str = "sample.mne") -> Path:
        target = self.work / name
        target.write_bytes(SAMPLE_MNEMONIC.read_bytes())
        return target



