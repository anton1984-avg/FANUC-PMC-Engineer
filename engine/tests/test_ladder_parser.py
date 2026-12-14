from __future__ import annotations

import unittest
from pathlib import Path

from .support import SAMPLE_MNEMONIC, TempHome, ensure_import_path

ensure_import_path()

from fanuc_engine.ladder_parser import parse_mnemonic  # noqa: E402


class ParserTest(TempHome):
    def test_fixture_structure(self) -> None:
        program = parse_mnemonic(SAMPLE_MNEMONIC)
        self.assertEqual(sum(len(sub.networks) for sub in program.programs), 6)
        self.assertEqual(len(program.subprograms), 1)
        self.assertEqual(program.subprograms[0].number, 100)
        self.assertEqual(program.subprograms[0].name, "TESTSUB")
        self.assertEqual(program.subprograms[0].comment, "TEST DATA SUBPROGRAM")
        self.assertEqual(len(program.main.networks), 1)
        self.assertEqual(len(program.subprograms[0].networks), 5)
        self.assertEqual(len(program.footer_networks), 0)
        self.assertEqual(len(program.calls), 1)
        self.assertEqual(program.calls[0]["target"], 100)
        self.assertEqual(program.calls[0]["from"], None)
        self.assertEqual(len(program.symbols.entries), 3)
        self.assertEqual(program.symbols.entry_count, 3)
        self.assertEqual(len(program.messages), 1)
        self.assertEqual(len(program.io), 1)
        self.assertEqual(len(program.io[0].modules), 2)
        self.assertEqual(program.unknown_lines, [])
        self.assertEqual(program.warnings, [])

    def test_round_trip_is_exact(self) -> None:
        program = parse_mnemonic(SAMPLE_MNEMONIC)
        original = SAMPLE_MNEMONIC.read_bytes().decode("utf-8").splitlines()
        start = next(section["start_line"] for section in program.sections if section["key"] == "3")
        body = original[start : start + len(program.ladder_lines)]
        self.assertEqual(program.render_ladder().splitlines(), body)
        self.assertEqual(program.ladder_lines, body)

    def test_instruction_fields(self) -> None:
        program = parse_mnemonic(SAMPLE_MNEMONIC)
        network = program.find_network("N00003")
        first = network.instructions[0]
        self.assertEqual(first.mnemonic, "RD")
        self.assertEqual(first.operand, "X19.5")
        self.assertEqual(first.symbol, "APN_OPEN")
        self.assertEqual(first.comment, "TEST DATA DOOR OPEN")
        self.assertEqual(first.role, "read")
        self.assertEqual(network.subprogram_number, 100)
        self.assertEqual(network.coil_address, "R5310.4")

    def test_sub_with_extra_operands(self) -> None:
        program = parse_mnemonic(SAMPLE_MNEMONIC)
        network = program.find_network("N00005")
        sub = next(instruction for instruction in network.instructions if instruction.mnemonic == "SUB")
        self.assertIsNotNone(sub)
        self.assertEqual(sub.sub_code, 24)
        self.assertEqual(sub.sub_name, "TMRB")
        self.assertEqual([extra.value for extra in sub.extra], ["340", "5000"])
        # The SP marker keeps its P-line as an extra operand with symbol/comment.
        sp_network = program.find_network("N00002")
        sp = sp_network.instructions[0]
        self.assertEqual(sp.sub_code, 71)
        self.assertEqual(sp.extra[0].value, "P100")
        self.assertEqual(sp.extra[0].symbol, "TESTSUB")

    def test_unknown_instruction_is_preserved_not_guessed(self) -> None:
        target = self.work / "unknown.mne"
        target.write_text(
            "%@A\n%@0\n4 31i-A PMC(EXT)\n%\n%@3\nN00001: XYZ        R0.0    ;(TEST    )   \"UNKNOWN\"\n        WRT        R0.1\n%@E\n",
            encoding="utf-8",
        )
        program = parse_mnemonic(target)
        network = program.find_network("N00001")
        unknown = network.instructions[0]
        self.assertEqual(unknown.mnemonic, "XYZ")
        self.assertFalse(unknown.recognized)
        self.assertEqual(unknown.role, "unknown")
        self.assertIn("XYZ", unknown.raw_lines[0])
        self.assertEqual(program.find_network("N00001").instructions[1].operand, "R0.1")

    def test_binary_file_is_rejected(self) -> None:
        target = self.work / "PMC1.000"
        target.write_bytes(b"FANUCROM" + b"\x00" * 128)
        with self.assertRaises(Exception) as caught:
            parse_mnemonic(target)
        self.assertIn("sections", str(caught.exception).lower())
