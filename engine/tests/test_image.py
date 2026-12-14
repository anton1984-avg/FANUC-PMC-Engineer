from __future__ import annotations

import unittest

from .support import TempHome, ensure_import_path, make_memdata

ensure_import_path()

from fanuc_engine.core.errors import UNSUPPORTED_FORMAT, EngineError  # noqa: E402
from fanuc_engine.fanuc.image import inspect_lad, inspect_memdata  # noqa: E402


class MemDataTest(TempHome):
    def test_valid_magic_is_reported(self) -> None:
        target = make_memdata(self.work / "PMC1.000")
        facts = inspect_memdata(target)
        self.assertEqual(facts["kind"], "memdata")
        self.assertTrue(facts["magic_ok"])
        self.assertEqual(facts["magic"], "FANUCROM")
        self.assertEqual(facts["size"], 4096)
        self.assertIsNone(facts["known_size_note"])
        self.assertTrue(any("size" in warning for warning in facts["warnings"]))

    def test_wrong_magic_is_rejected(self) -> None:
        target = self.work / "notfanuc.000"
        target.write_bytes(b"NOTFANUC" + b"\x00" * 64)
        with self.assertRaises(EngineError) as caught:
            inspect_memdata(target)
        self.assertEqual(caught.exception.code, UNSUPPORTED_FORMAT)

    def test_lad_is_not_parsed(self) -> None:
        target = self.work / "project.LAD"
        target.write_bytes(b"\x00\x01\x02\x03" * 16)
        facts = inspect_lad(target)
        self.assertEqual(facts["kind"], "lad")
        self.assertFalse(facts["parsed"])
        self.assertIn("proprietary", facts["format"].lower())
