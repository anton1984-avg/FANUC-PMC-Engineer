from __future__ import annotations

import unittest

from .support import TempHome, ensure_import_path

ensure_import_path()

from fanuc_engine.address_analyzer.index import AddressIndex  # noqa: E402
from fanuc_engine.ladder_parser import parse_mnemonic  # noqa: E402
from fanuc_engine.m_code_analyzer import MCodeAnalyzer  # noqa: E402
from fanuc_engine.tools.handlers import dispatch  # noqa: E402

M_FIXTURE = """%@A
%@0
4 31i-A PMC(EXT)
%
%@1
01 TEST DATA MACHINE
%
%@2-C2
R1000.0 M000#1
$1 'M000#1'
R1093.6 M750#1
$1 'M750#1 TEST DOOR OPEN'
%
%@3
N00001: RD         F7.0    ;(MF#1    )   "M STROBE"
        SUB        25      ; DECB
                   0124
                   F10
                   0
                   R1000
N00002: RD         R1093.6 ;(M750#1  )   "M750"
        WRT        R5310.4 ;(APN_OPEN)   "TEST DATA"
N00003: SUB        64      ; END
%
%@4
A038.3 2019
%
%@5
CH01: X019 2  0  1 /16
%
%@E
"""


class MCodeAnalyzerTest(TempHome):
    def setUp(self) -> None:
        super().setUp()
        self.target = self.work / "m_codes.mne"
        self.target.write_text(M_FIXTURE, encoding="utf-8")
        self.program = parse_mnemonic(self.target)
        self.index = AddressIndex.build(self.program)
        self.analyzer = MCodeAnalyzer.build(self.program, self.index)

    def test_decode_block_is_read_from_the_ladder(self) -> None:
        self.assertEqual(len(self.analyzer.blocks), 1)
        block = self.analyzer.blocks[0]
        self.assertEqual((block.path, block.count, block.source, block.offset, block.destination), (1, 768, "F10", 0, "R1000"))
        self.assertEqual(block.parameter, "0124")
        self.assertEqual((block.start, block.end), (0, 767))
        self.assertEqual(block.address_for(750), "R1093.6")
        self.assertIsNone(block.address_for(1000))

    def test_resolve_declared_and_used(self) -> None:
        resolution = self.analyzer.resolve(750)
        path1 = resolution["paths"][0]
        self.assertTrue(path1["declared"])
        self.assertEqual(path1["address"], "R1093.6")
        self.assertEqual(path1["readers"], 1)
        self.assertEqual(path1["reader_networks"], ["N00002:"])
        self.assertEqual(resolution["conflicts"], [])

    def test_declared_address_mismatch_is_a_conflict(self) -> None:
        text = M_FIXTURE.replace("R1093.6 M750#1", "R1093.7 M750#1")
        target = self.work / "mismatch.mne"
        target.write_text(text, encoding="utf-8")
        program = parse_mnemonic(target)
        analyzer = MCodeAnalyzer.build(program)
        kinds = [conflict["kind"] for conflict in analyzer.conflicts]
        self.assertIn("symbol_address_mismatch", kinds)

    def test_free_candidates_exclude_declared_and_used(self) -> None:
        candidates = self.analyzer.suggest_free(5)
        codes = {candidate["m_code"] for candidate in candidates}
        self.assertNotIn(750, codes)
        self.assertNotIn(0, codes)
        self.assertEqual(len(candidates), 5)
        self.assertTrue(all(candidate["evidence"] == "decoded_unused" for candidate in candidates))

    def test_handler_summary_and_resolve(self) -> None:
        context = self.context()
        summary = dispatch("analyze_m_codes", {"path": str(self.target)}, context)
        self.assertEqual(summary.data["declared_m_codes"], 2)
        self.assertEqual(summary.data["used_m_codes"], 1)
        self.assertEqual(summary.data["declared_but_unused"], 1)
        self.assertEqual(len(summary.data["decode_blocks"]), 1)
        resolved = dispatch("analyze_m_codes", {"path": str(self.target), "m_code": 750}, context)
        self.assertEqual(resolved.data["resolution"]["paths"][0]["address"], "R1093.6")
        free = dispatch("analyze_m_codes", {"path": str(self.target), "find_free": True, "count": 2}, context)
        self.assertEqual(len(free.data["candidates"]), 2)
