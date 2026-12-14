from __future__ import annotations

import unittest

from .support import SAMPLE_MNEMONIC, TempHome, ensure_import_path

ensure_import_path()

from fanuc_engine.fanuc.mnemonic_header import scan_mnemonic  # noqa: E402


class MnemonicScanTest(TempHome):
    def test_fixture_structure(self) -> None:
        facts = scan_mnemonic(SAMPLE_MNEMONIC)
        self.assertEqual([section["key"] for section in facts["sections"]], ["A", "0", "1", "2-C2", "3", "4", "5", "E"])
        self.assertEqual(facts["params"]["4"], "31i-A PMC(EXT)")
        self.assertEqual(facts["title"]["01"], "TEST DATA MACHINE WORKS")
        self.assertEqual(facts["title"]["02"], "TEST DATA LATHE MODEL")
        self.assertEqual(facts["ladder"]["networks"], 6)
        self.assertEqual(facts["ladder"]["subprograms"], 1)
        self.assertEqual(facts["ladder"]["subprogram_ends"], 1)
        self.assertEqual(facts["ladder"]["subprogram_calls"], 1)
        self.assertEqual(facts["ladder"]["subprogram_ids"], [100])
        self.assertEqual(facts["symbols"]["address_entries"], 3)
        self.assertEqual(facts["symbols"]["comment_lines"], 3)
        self.assertEqual(facts["messages"]["entries"], 1)
        self.assertEqual(facts["io"]["channel_count"], 1)
        self.assertEqual(facts["io"]["module_count"], 2)
        self.assertEqual(facts["encoding"], "utf-8")
        self.assertEqual(facts["warnings"], [])
        self.assertEqual(facts["pmc_type"], "31i-A PMC(EXT)")
        self.assertFalse(facts["parsed"])

    def test_cp1251_and_truncation_warning(self) -> None:
        target = self.work / "cp1251.mne"
        body = "%@A\n%@0\n4 31i-A PMC(EXT)\n%\n%@1\n01 СТАНОК ТЕСТ\n%\n%@3\nN00001: RD R0.0\n"
        target.write_bytes(body.encode("cp1251"))
        facts = scan_mnemonic(target)
        self.assertEqual(facts["encoding"], "cp1251")
        self.assertEqual(facts["title"]["01"], "СТАНОК ТЕСТ")
        self.assertTrue(any("%@E" in warning for warning in facts["warnings"]))

    def test_text_without_sections_is_rejected(self) -> None:
        target = self.work / "plain.txt"
        target.write_text("just some text\n", encoding="utf-8")
        with self.assertRaises(Exception) as caught:
            scan_mnemonic(target)
        self.assertIn("sections", str(caught.exception))
