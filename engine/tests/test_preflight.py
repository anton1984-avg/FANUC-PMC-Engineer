from __future__ import annotations

import unittest
from pathlib import Path

from .support import SAMPLE_MNEMONIC, TempHome, ensure_import_path

ensure_import_path()

from fanuc_engine.core.errors import EngineError  # noqa: E402
from fanuc_engine.ladder_parser import parse_mnemonic  # noqa: E402
from fanuc_engine.m_code_analyzer.analyzer import decode_parameter  # noqa: E402
from fanuc_engine.preflight import run_preflight  # noqa: E402
from fanuc_engine.tools.handlers import dispatch  # noqa: E402

BASE = """%@A
%@0
4 31i-A PMC(EXT)
%
%@1
01 TEST DATA MACHINE
%
"""


def program_text(ladder: str, symbols: str = "", messages: str = "") -> str:
    return (
        BASE
        + "%@2-C2\n"
        + symbols
        + "%\n%@3\n"
        + ladder
        + "%\n%@4\n"
        + messages
        + "%\n%@5\nCH01: X019 2  0  1 /16\n%\n%@E\n"
    )


class DecodeParameterTest(unittest.TestCase):
    def test_base_formats(self) -> None:
        for value in ("0001", "0002", "0004", "1", "2", "4"):
            decoded = decode_parameter(value)
            self.assertIsNotNone(decoded, value)
            self.assertEqual(decoded["count"], 8, value)
            self.assertEqual(decoded["format"].split("-")[0], "base")

    def test_reference_machine_formats(self) -> None:
        self.assertEqual(decode_parameter("904")["count"], 576)
        self.assertEqual(decode_parameter("0904")["count"], 576)
        self.assertEqual(decode_parameter("124")["count"], 768)
        self.assertEqual(decode_parameter("0124")["count"], 768)

    def test_extended_formats(self) -> None:
        self.assertEqual(decode_parameter("0204")["count"], 128)
        self.assertEqual(decode_parameter("0991")["count"], 6336)
        self.assertEqual(decode_parameter("0094")["count"], 576)

    def test_invalid_values(self) -> None:
        for value in ("0000", "0003", "abc", "10000"):
            self.assertIsNone(decode_parameter(value), value)


class PreflightAddressTest(TempHome):
    def setup_program(self, ladder: str, symbols: str = "", messages: str = ""):
        target = self.work / "preflight.mne"
        target.write_text(program_text(ladder, symbols, messages), encoding="utf-8")
        return parse_mnemonic(target)

    def test_physical_io_must_be_confirmed(self) -> None:
        program = parse_mnemonic(SAMPLE_MNEMONIC)
        design = {
            "symbols": [
                {"address": "Y16.0", "symbol": "APN_COIL_AP", "comment": "TEST"},
                {"address": "X0019.5", "symbol": "APN_OPEN", "comment": "TEST"},
            ]
        }
        result = run_preflight(design, program)
        codes = [check["code"] for check in result["blocking"]]
        self.assertIn("io_address_unconfirmed", codes)
        self.assertFalse(result["passed"])

    def test_io_can_be_explicitly_confirmed(self) -> None:
        program = parse_mnemonic(SAMPLE_MNEMONIC)
        design = {
            "allow_unconfirmed_io": True,
            "symbols": [{"address": "Y20.0", "symbol": "SPARE", "comment": "TEST"}],
        }
        result = run_preflight(design, program)
        self.assertNotIn(
            "io_address_unconfirmed", [check["code"] for check in result["blocking"]]
        )

    def test_keep_relay_with_symbol_is_blocked(self) -> None:
        program = self.setup_program(
            "N00001: RD         R9091.1 ;(1       )   \"ON\"\n"
            "N00002: SUB        64      ; END  \n",
            symbols="K0071.0 PCP_INTERNAL\n$1 'PCP INTERNAL'\n",
        )
        design = {
            "insert_instructions": [
                {
                    "network": "N00001",
                    "after": {"mnemonic": "RD", "operand": "R9091.1"},
                    "instructions": [{"mnemonic": "AND", "operand": "K71.0", "symbol": "ENB"}],
                }
            ]
        }
        result = run_preflight(design, program)
        codes = [check["code"] for check in result["blocking"]]
        self.assertIn("k_bit_symbol_occupied", codes)

    def test_alarm_message_blocks(self) -> None:
        program = self.setup_program(
            "N00001: RD         R9091.1 ;(1       )   \"ON\"\n"
            "        WRT        A38.1   ;(MG0100  )   \"ALARM\"\n"
            "N00002: SUB        64      ; END  \n",
            messages="A038.1 100\n",
        )
        design = {
            "insert_instructions": [
                {
                    "network": "N00001",
                    "after": {"mnemonic": "RD", "operand": "R9091.1"},
                    "instructions": [{"mnemonic": "WRT", "operand": "A38.1", "symbol": "MG0100"}],
                }
            ]
        }
        result = run_preflight(design, program)
        self.assertIn("alarm_message_used", [check["code"] for check in result["blocking"]])

    def test_motion_gated_by_cycle_deadlock(self) -> None:
        program = self.setup_program(
            "N00001: RD         R9091.1 ;(1       )   \"ON\"\n"
            "        WRT        R5310.0 ;(CMD     )   \"CMD\"\n"
            "N00002: SUB        64      ; END  \n"
        )
        design = {
            "append_networks": [
                {
                    "subprogram": 1,
                    "after_network": "N00002",
                    "networks": [
                        {
                            "instructions": [
                                {"mnemonic": "RD", "operand": "R900.0"},
                                {"mnemonic": "WRT", "operand": "Y20.0"},
                            ]
                        }
                    ],
                }
            ],
            "allow_unconfirmed_io": True,
        }
        result = run_preflight(design, program)
        self.assertIn("motion_gated_by_cycle", [check["code"] for check in result["blocking"]])

    def test_tool_reports_blocking(self) -> None:
        target = self.copy_fixture()
        design = {"symbols": [{"address": "Y16.0", "symbol": "TEST", "comment": "TEST"}]}
        result = dispatch("preflight_change", {"path": str(target), "design": design}, self.context())
        self.assertFalse(result.data["passed"])
        self.assertGreaterEqual(len(result.data["blocking"]), 1)


class MCodePreflightTest(TempHome):
    def test_dead_zone_code_is_blocked(self) -> None:
        ladder = (
            "N00001: SUB        71      ; SP   \n"
            "                   P1003   ;(FI_M#1  ) \"FIN\"\n"
            "N00002: RD         R9091.1 ;(1       )   \"ON\"\n"
            "        WRT        R1090.0 ;(FIN     )   \"FIN\"\n"
            "N00003: SUB        72      ; SPE  \n"
            "N00004: SUB        71      ; SP   \n"
            "                   P1      ;(MAIN    ) \"MAIN\"\n"
            "N00005: RD         F7.0    ;(MF#1    )   \"M STROBE\"\n"
            "        SUB        25      ; DECB \n"
            "                   904\n"
            "                   F10\n"
            "                   0\n"
            "                   R1000\n"
            "N00006: SUB        72      ; SPE  \n"
            "N00007: SUB        64      ; END  \n"
        )
        target = self.work / "m_dead.mne"
        target.write_text(program_text(ladder), encoding="utf-8")
        program = parse_mnemonic(target)
        design = {
            "symbols": [{"address": "R1093.6", "symbol": "M750#1", "comment": "M750"}],
        }
        result = run_preflight(design, program)
        codes = [check["code"] for check in result["blocking"]]
        self.assertIn("m_code_not_decodable", codes)
        self.assertFalse(result["passed"])

    def test_decoded_code_without_fin_is_blocked(self) -> None:
        ladder = (
            "N00001: SUB        71      ; SP   \n"
            "                   P1003   ;(FI_M#1  ) \"FIN\"\n"
            "N00002: RD         R9091.1 ;(1       )   \"ON\"\n"
            "        WRT        R1090.0 ;(FIN     )   \"FIN\"\n"
            "N00003: SUB        72      ; SPE  \n"
            "N00004: SUB        71      ; SP   \n"
            "                   P1      ;(MAIN    ) \"MAIN\"\n"
            "N00005: RD         F7.0    ;(MF#1    )   \"M STROBE\"\n"
            "        SUB        25      ; DECB \n"
            "                   0124\n"
            "                   F10\n"
            "                   0\n"
            "                   R1000\n"
            "N00006: SUB        72      ; SPE  \n"
            "N00007: SUB        64      ; END  \n"
        )
        target = self.work / "m_fin.mne"
        target.write_text(program_text(ladder), encoding="utf-8")
        program = parse_mnemonic(target)
        design = {
            "symbols": [{"address": "R1001.0", "symbol": "M008#1", "comment": "M8"}],
        }
        result = run_preflight(design, program)
        codes = [code["code"] for code in result["blocking"]]
        self.assertIn("m_code_missing_fin", codes)

        design["insert_instructions"] = [
            {
                "network": "N00002",
                "after": {"mnemonic": "RD", "operand": "R9091.1"},
                "instructions": [{"mnemonic": "OR", "operand": "R1001.0"}],
            }
        ]
        result = run_preflight(design, program)
        self.assertNotIn("m_code_missing_fin", [code["code"] for code in result["blocking"]])


class VerifiedFactsTest(TempHome):
    def test_recorded_io_point_unlocks_physical_candidate(self) -> None:
        target = self.copy_fixture()
        context = self.context()
        dispatch(
            "record_verification",
            {
                "path": str(target),
                "kind": "io_point",
                "data": {"address": "Y20.0"},
                "evidence": "PMC CONFIGURATION CH01 Y020 point 0",
            },
            context,
        )
        free = dispatch(
            "find_free_addresses",
            {"path": str(target), "kind": "Y", "start": "Y20.0", "count": 1},
            context,
        )
        self.assertEqual(free.data["candidates"][0]["address"], "Y20.0")
        self.assertEqual(free.data["candidates"][0]["evidence_class"], "physically_free")

    def test_used_unconfirmed_io_is_reported(self) -> None:
        target = self.copy_fixture()
        result = dispatch(
            "find_free_addresses",
            {"path": str(target), "kind": "X", "start": "X19.0", "count": 2},
            self.context(),
        )
        addresses = [item["address"] for item in result.data["used_unconfirmed"]]
        self.assertIn("X19.5", addresses)

    def test_verified_m_code_passes_and_records_fact(self) -> None:
        target = self.write_fin_program()
        context = self.context()
        dispatch(
            "record_verification",
            {
                "path": str(target),
                "kind": "m_code",
                "data": {"m_code": 8, "path": 1, "address": "R1001.0"},
                "evidence": "unit test: M8 bit appeared",
            },
            context,
        )
        design = {"symbols": [{"address": "R1001.0", "symbol": "M008#1", "comment": "M8"}]}
        result = dispatch("preflight_change", {"path": str(target), "design": design}, context)
        codes = [check["code"] for check in result.data["blocking"]]
        self.assertNotIn("m_code_not_verified", codes)
        self.assertIn("m_code_missing_fin", codes)

    def test_unverified_m_code_is_blocked(self) -> None:
        target = self.write_fin_program()
        design = {"symbols": [{"address": "R1001.0", "symbol": "M008#1", "comment": "M8"}]}
        result = dispatch("preflight_change", {"path": str(target), "design": design}, self.context())
        codes = [check["code"] for check in result.data["blocking"]]
        self.assertIn("m_code_not_verified", codes)

    def test_fin_branch_must_reference_the_m_bit(self) -> None:
        program = self.setup_program_with_fin()
        design = {
            "symbols": [{"address": "R1001.0", "symbol": "M008#1", "comment": "M8"}],
            "allow_unverified_m": True,
            "insert_instructions": [
                {
                    "network": "N00002",
                    "after": {"mnemonic": "RD", "operand": "R9091.1"},
                    "instructions": [{"mnemonic": "AND", "operand": "R5311.7"}],
                }
            ],
        }
        result = run_preflight(design, program)
        self.assertIn("m_code_fin_branch_invalid", [check["code"] for check in result["blocking"]])

    def write_fin_program(self) -> Path:
        ladder = (
            "N00001: SUB        71      ; SP   \n"
            "                   P1003   ;(FI_M#1  ) \"FIN\"\n"
            "N00002: RD         R9091.1 ;(1       )   \"ON\"\n"
            "        WRT        R1090.0 ;(FIN     )   \"FIN\"\n"
            "N00003: SUB        72      ; SPE  \n"
            "N00004: SUB        71      ; SP   \n"
            "                   P1      ;(MAIN    ) \"MAIN\"\n"
            "N00005: RD         F7.0    ;(MF#1    )   \"M STROBE\"\n"
            "        SUB        25      ; DECB \n"
            "                   0124\n"
            "                   F10\n"
            "                   0\n"
            "                   R1000\n"
            "N00006: SUB        72      ; SPE  \n"
            "N00007: SUB        64      ; END  \n"
        )
        target = self.work / "m_fin_branch.mne"
        target.write_text(program_text(ladder), encoding="utf-8")
        return target

    def setup_program_with_fin(self):
        return parse_mnemonic(self.write_fin_program())


class MCodeValidationTest(TempHome):
    def write(self, ladder: str) -> Path:
        target = self.work / "m_validation.mne"
        target.write_text(program_text(ladder), encoding="utf-8")
        return target

    @staticmethod
    def ladder(with_fin: bool = True, bit_read: bool = True) -> str:
        lines = []
        if with_fin:
            lines += [
                "N00001: SUB        71      ; SP   ",
                "                   P1003   ;(FI_M#1  ) \"FIN\"",
                "N00002: RD         R9091.1 ;(1       )   \"ON\"",
                "        WRT        R1090.0 ;(FIN     )   \"FIN\"",
                "N00003: SUB        72      ; SPE  ",
            ]
        lines += [
            "N00004: SUB        71      ; SP   ",
            "                   P1      ;(MAIN    ) \"MAIN\"",
            "N00005: RD         F7.0    ;(MF#1    )   \"M STROBE\"",
            "        SUB        25      ; DECB ",
            "                   0124",
            "                   F10",
            "                   0",
            "                   R1000",
        ]
        if bit_read:
            lines += [
                "N00006: RD         R1001.0 ;(M008#1  )   \"M8\"",
                "        WRT        R5310.0 ;(CMD     )   \"CMD\"",
            ]
        lines += [
            "N00009: SUB        72      ; SPE  ",
            "N00010: SUB        64      ; END  ",
        ]
        return "\n".join(lines) + "\n"

    def design(self, **extra):
        design = {
            "m_codes": [{"code": 8, "path": 1, "address": "R1001.0"}],
            "allow_unverified_m": True,
            "insert_instructions": [
                {
                    "network": "N00002",
                    "after": {"mnemonic": "RD", "operand": "R9091.1"},
                    "instructions": [
                        {"mnemonic": "OR", "operand": "R1001.0"},
                        {"mnemonic": "AND", "operand": "R5311.7"},
                    ],
                }
            ],
        }
        design.update(extra)
        return design

    def test_used_bit_blocks_by_default(self) -> None:
        program = parse_mnemonic(self.write(self.ladder()))
        result = run_preflight(self.design(), program)
        blocking = [check for check in result["blocking"] if check["code"] == "m_code_bit_in_use"]
        self.assertEqual(len(blocking), 1)
        self.assertFalse(result["passed"])

    def test_used_bit_is_only_a_warning_with_allow_reuse(self) -> None:
        program = parse_mnemonic(self.write(self.ladder()))
        result = run_preflight(self.design(allow_reuse_m=True), program)
        self.assertFalse(
            [check for check in result["blocking"] if check["code"] == "m_code_bit_in_use"]
        )
        warnings = [check for check in result["checks"] if check["code"] == "m_code_bit_in_use"]
        self.assertEqual(warnings[0]["level"], "warning")
        self.assertTrue(result["passed"], result["blocking"])

    def test_existing_fin_branch_allows_reuse(self) -> None:
        ladder = self.ladder().replace(
            'N00002: RD         R9091.1 ;(1       )   "ON"\n'
            "        WRT        R1090.0 ;(FIN     )   \"FIN\"",
            'N00002: RD         R9091.1 ;(1       )   "ON"\n'
            "        OR         R1001.0 ;(M008#1  )   \"M8\"\n"
            "        WRT        R1090.0 ;(FIN     )   \"FIN\"",
        )
        program = parse_mnemonic(self.write(ladder))
        design = {
            "m_codes": [{"code": 8, "path": 1, "address": "R1001.0"}],
            "allow_unverified_m": True,
            "allow_reuse_m": True,
        }
        result = run_preflight(design, program)
        self.assertNotIn("m_code_missing_fin", [check["code"] for check in result["blocking"]])
        self.assertIn("m_code_fin_existing", [check["code"] for check in result["checks"]])
        self.assertTrue(result["passed"], result["blocking"])

    def test_missing_fi_m_subprogram_blocks(self) -> None:
        program = parse_mnemonic(self.write(self.ladder(with_fin=False)))
        result = run_preflight(self.design(), program)
        self.assertIn("m_code_fin_not_found", [check["code"] for check in result["blocking"]])

    def test_unknown_decb_format_means_not_decoded(self) -> None:
        ladder = self.ladder().replace("                   0124", "                   0003")
        program = parse_mnemonic(self.write(ladder))
        result = run_preflight(self.design(), program)
        self.assertIn("m_code_not_decoded", [check["code"] for check in result["blocking"]])
        self.assertFalse(result["passed"])


class AnchorSelectionTest(TempHome):
    def test_network_by_coil_is_unique(self) -> None:
        program = parse_mnemonic(SAMPLE_MNEMONIC)
        design = {
            "insert_instructions": [
                {
                    "network_by": {"coil": "R5310.4"},
                    "after": {"mnemonic": "RD", "operand": "X19.5"},
                    "instructions": [{"mnemonic": "OR", "operand": "R5310.0"}],
                }
            ]
        }
        result = run_preflight(design, program)
        self.assertNotIn("anchor_unresolved", [check["code"] for check in result["blocking"]])

    def test_ambiguous_selector_is_rejected(self) -> None:
        program = parse_mnemonic(SAMPLE_MNEMONIC)
        design = {
            "insert_instructions": [
                {
                    "network_by": {"contains": "RD"},
                    "after": {"mnemonic": "RD", "operand": "X19.5"},
                    "instructions": [{"mnemonic": "OR", "operand": "R5310.0"}],
                }
            ]
        }
        result = run_preflight(design, program)
        self.assertIn("anchor_unresolved", [check["code"] for check in result["blocking"]])
