from __future__ import annotations

import json
import random
import unittest
from pathlib import Path

from .support import TempHome, ensure_import_path

ensure_import_path()

from fanuc_engine.core.errors import EngineError  # noqa: E402
from fanuc_engine.password import NO_PW_BLOCK, decode_password, encode_password, inspect_password, unlock_image  # noqa: E402
from fanuc_engine.password.codec import decode_edit_differential, encode_edit_differential  # noqa: E402
from fanuc_engine.password.update import _symbols_csv, build_compile_command  # noqa: E402
from fanuc_engine.ladder_parser import parse_mnemonic  # noqa: E402
from fanuc_engine.tools.handlers import dispatch  # noqa: E402


class DifferentialXorTest(unittest.TestCase):
    def test_round_trip(self) -> None:
        for password in ("12345678", "24681012", "abcd1234", "x"):
            block = encode_edit_differential(password)
            self.assertEqual(decode_edit_differential(block), password)

    def test_non_printable_block_is_rejected(self) -> None:
        self.assertIsNone(decode_edit_differential(bytes(range(16))))


def make_basis(seed: int = 7) -> dict[str, object]:
    rng = random.Random(seed)
    base = bytes(rng.randrange(256) for _ in range(16))
    vectors = [bytes(rng.randrange(256) for _ in range(16)) for _ in range(56)]
    return {"base": base, "vectors": vectors}


def write_basis(path: Path, basis: dict[str, object]) -> None:
    payload = {
        "base": bytes(basis["base"]).hex(),
        "vectors": [item.hex() for item in basis["vectors"]],
    }
    path.write_text(json.dumps(payload), encoding="utf-8")


class PasswordCodecTest(unittest.TestCase):
    def test_round_trip(self) -> None:
        basis = make_basis()
        for password in ("00000000", "12345678", "abcd1234", "l"):
            block = encode_password(password, basis)
            self.assertEqual(decode_password(block, basis), password.rstrip())

    def test_unknown_block_does_not_decode(self) -> None:
        basis = make_basis()
        self.assertIsNone(decode_password(NO_PW_BLOCK[:16], basis))

    def test_wrong_basis_is_not_silently_accepted(self) -> None:
        basis = make_basis(1)
        other = make_basis(2)
        block = encode_password("12345678", basis)
        self.assertNotEqual(decode_password(block, other), "12345678")


class PasswordStatusTest(TempHome):
    def setUp(self) -> None:
        super().setUp()
        self.basis = make_basis()
        self.basis_path = self.work / "basis.json"
        write_basis(self.basis_path, self.basis)
        self.layout_path = self.work / "layouts.json"
        self.layout_path.write_text(
            json.dumps(
                {
                    "layouts": {
                        "TEST": {
                            "pmc_type": "TEST",
                            "offsets": {"edit": 64, "view": 96},
                            "tail": 128,
                            "no_password_block": NO_PW_BLOCK.hex(),
                            "basis_file": str(self.basis_path),
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        self.image = self.work / "source" / "PMC1.000"
        self.image.parent.mkdir()
        data = bytearray(256)
        data[:8] = b"FANUCROM"
        data[64:128] = NO_PW_BLOCK + NO_PW_BLOCK
        self.image.write_bytes(bytes(data))

    def test_unprotected_image(self) -> None:
        result = inspect_password(
            self.image, pmc_type="TEST", layout_file=self.layout_path
        )
        self.assertEqual(result["state"], "unprotected")
        for slot in result["slots"]:
            self.assertEqual(slot["state"], "not_set")

    def test_decoded_password(self) -> None:
        data = bytearray(self.image.read_bytes())
        data[64:80] = encode_password("12345678", self.basis)
        self.image.write_bytes(bytes(data))
        result = inspect_password(
            self.image, pmc_type="TEST", layout_file=self.layout_path
        )
        self.assertEqual(result["state"], "protected_decoded")
        self.assertEqual(result["decoded"]["edit"], "12345678")

    def test_set_but_no_basis_is_not_guessed(self) -> None:
        data = bytearray(self.image.read_bytes())
        data[64:80] = b"\x11" * 16
        self.image.write_bytes(bytes(data))
        layout = json.loads(self.layout_path.read_text(encoding="utf-8"))
        layout["layouts"]["TEST"]["basis_file"] = ""
        self.layout_path.write_text(json.dumps(layout), encoding="utf-8")
        result = inspect_password(
            self.image, pmc_type="TEST", layout_file=self.layout_path
        )
        self.assertEqual(result["state"], "protected_unreadable")
        self.assertNotIn("edit", result["decoded"])

    def test_basis_mismatch_is_reported_separately(self) -> None:
        other_basis = make_basis(99)
        data = bytearray(self.image.read_bytes())
        data[64:80] = encode_password("12345678", other_basis)
        self.image.write_bytes(bytes(data))
        result = inspect_password(
            self.image, pmc_type="TEST", layout_file=self.layout_path
        )
        self.assertEqual(result["state"], "protected_basis_mismatch")
        self.assertTrue(result.get("basis_mismatch"))
        self.assertIn("does not solve", " ".join(result["warnings"]))

    def test_unknown_type_is_honest(self) -> None:
        result = inspect_password(self.image, pmc_type="31i-A PMC(MEM-B,EXT)")
        self.assertEqual(result["state"], "unknown_layout")
        self.assertEqual(result["slots"], [])
        self.assertTrue(result["warnings"])

    def test_tool_reports_decoded(self) -> None:
        data = bytearray(self.image.read_bytes())
        data[64:80] = encode_password("4567", self.basis)
        self.image.write_bytes(bytes(data))
        result = dispatch(
            "password_status",
            {
                "path": str(self.image),
                "pmc_type": "TEST",
                "layout_file": str(self.layout_path),
            },
            self.context(),
        )
        self.assertEqual(result.data["decoded"].get("edit"), "4567")
        self.assertIn("4567", result.summary)


class PasswordUnlockTest(TempHome):
    def test_unlock_writes_a_copy_only(self) -> None:
        source = self.work / "source" / "PMC1.000"
        source.parent.mkdir()
        data = bytearray(256)
        data[:8] = b"FANUCROM"
        data[64:96] = b"\x22" * 32
        source.write_bytes(bytes(data))
        layout = {
            "offsets": {"edit": 64, "view": 96},
            "no_password_block": NO_PW_BLOCK.hex(),
        }
        output = self.work / "out" / "PMC1_unlocked.000"
        result = unlock_image(source, output, layout)
        self.assertTrue(output.exists())
        self.assertEqual(output.read_bytes()[64:96], NO_PW_BLOCK[:32])
        self.assertEqual(source.read_bytes()[64:96], b"\x22" * 32)
        self.assertEqual(result["patched_bytes"], 64)

    def test_tail_is_written_without_donor(self) -> None:
        source = self.work / "source" / "PMC1.000"
        source.parent.mkdir()
        data = bytearray(256)
        data[:8] = b"FANUCROM"
        data[64:128] = b"\x22" * 64
        data[128:132] = b"\x99" * 4
        source.write_bytes(bytes(data))
        layout = {
            "offsets": {"edit": 64, "view": 96},
            "tail": 128,
            "no_password_block": NO_PW_BLOCK.hex(),
            "no_password_tail": "6f120be1",
        }
        output = self.work / "out" / "PMC1_unlocked.000"
        result = unlock_image(source, output, layout)
        payload = output.read_bytes()
        self.assertEqual(payload[64:128], (NO_PW_BLOCK[:32]) * 2)
        self.assertEqual(payload[128:132], bytes.fromhex("6f120be1"))
        self.assertEqual(result["patched_bytes"], 68)
        self.assertEqual(source.read_bytes()[128:132], b"\x99" * 4)

    def test_donor_copies_the_tail(self) -> None:
        source = self.work / "source" / "PMC1.000"
        donor = self.work / "donor" / "PMC1.000"
        source.parent.mkdir()
        donor.parent.mkdir()
        source_data = bytearray(256)
        source_data[:8] = b"FANUCROM"
        source_data[64:128] = b"\x22" * 64
        source_data[128:132] = b"\x99" * 4
        source.write_bytes(bytes(source_data))
        donor_data = bytearray(source_data)
        donor_data[64:128] = (NO_PW_BLOCK[:32]) * 2
        donor_data[128:132] = b"\xaa\xbb\xcc\xdd"
        donor.write_bytes(bytes(donor_data))
        layout = {
            "offsets": {"edit": 64, "view": 96},
            "tail": 128,
            "no_password_block": NO_PW_BLOCK.hex(),
        }
        output = self.work / "out" / "PMC1_unlocked.000"
        result = unlock_image(source, output, layout, donor_path=donor)
        payload = output.read_bytes()
        self.assertEqual(payload[64:128], (NO_PW_BLOCK[:32]) * 2)
        self.assertEqual(payload[128:132], b"\xaa\xbb\xcc\xdd")
        self.assertEqual(result["patched_bytes"], 68)
        self.assertNotEqual(
            __import__("hashlib").sha256(payload).hexdigest(),
            __import__("hashlib").sha256(source.read_bytes()).hexdigest(),
        )

    def test_same_folder_is_refused(self) -> None:
        source = self.work / "source" / "PMC1.000"
        source.parent.mkdir()
        source.write_bytes(b"FANUCROM" + bytes(248))
        layout = {"offsets": {"edit": 64, "view": 96}, "no_password_block": NO_PW_BLOCK.hex()}
        with self.assertRaises(EngineError):
            unlock_image(source, source.parent / "copy.000", layout)

    def test_bad_donor_is_refused(self) -> None:
        source = self.work / "source" / "PMC1.000"
        donor = self.work / "donor" / "PMC1.000"
        source.parent.mkdir()
        donor.parent.mkdir()
        source.write_bytes(b"FANUCROM" + bytes(248))
        donor.write_bytes(b"FANUCROM" + b"\x33" * 248)
        layout = {"offsets": {"edit": 64, "view": 96}, "no_password_block": NO_PW_BLOCK.hex()}
        with self.assertRaises(EngineError):
            unlock_image(source, self.work / "out" / "PMC1.000", layout, donor_path=donor)

    def test_tool_requires_confirmation(self) -> None:
        source = self.work / "source" / "PMC1.000"
        source.parent.mkdir()
        source.write_bytes(b"FANUCROM" + bytes(248))
        with self.assertRaises(EngineError):
            dispatch(
                "password_unlock",
                {"path": str(source), "output_path": str(self.work / "out" / "x.000")},
                self.context(),
            )



class ZeroFEditLayoutTest(TempHome):
    def test_0i_f_edit_slot_decodes_via_differential_xor(self) -> None:
        image = self.work / "zerof.000"
        data = bytearray(393344)
        data[:8] = b"FANUCROM"
        data[0x22C : 0x22C + 16] = encode_edit_differential("12345678")
        data[0x24C : 0x24C + 32] = NO_PW_BLOCK
        image.write_bytes(bytes(data))
        result = inspect_password(image, pmc_type="0i-F PMC(MEM-B,EXI)")
        self.assertEqual(result["decoded"], {"edit": "12345678"})
        self.assertEqual(result["slots"][0]["method"], "differential_xor")


class SymbolCsvTest(TempHome):
    def test_changed_symbols_are_rendered_for_extsym(self) -> None:
        text = """%@A
%@0
4 0i-D PMC
%
%@2-C2
R5310.4 APN_OPEN
$1 'DOOR OPEN'
%
%@3
N00001: RD         R9091.1 ;(1       )   "ON"
N00002: SUB        64      ; END
%
%@E
"""
        source_path = self.work / "source.mne"
        source_path.write_text(text, encoding="utf-8")
        reference_text = text.replace("R5310.4 APN_OPEN\n$1 'DOOR OPEN'\n", "")
        reference_path = self.work / "reference.mne"
        reference_path.write_text(reference_text, encoding="utf-8")
        csv_text, changed = _symbols_csv(parse_mnemonic(source_path), parse_mnemonic(reference_path))
        self.assertIn("APN_OPEN,,BOOL,R5310.4,DOOR OPEN", csv_text)
        self.assertEqual(changed, ["R5310.4"])


class PasswordCompileCommandTest(unittest.TestCase):
    def test_pmc_type_shapes(self) -> None:
        from fanuc_engine.fanuc.pmtypes import TYPE_SHAPE

        self.assertIsNotNone(TYPE_SHAPE.match("31i-A PMC(MEM-B,EXT)"))
        self.assertIsNotNone(TYPE_SHAPE.match("0i Mate-D PMC/L"))
        self.assertIsNone(TYPE_SHAPE.match("not a pmc"))

    def test_commands(self) -> None:
        self.assertEqual(build_compile_command("remove"), "Compile /password=0")
        self.assertEqual(build_compile_command("set", password="123"), "Compile /password=2 123")
        self.assertEqual(
            build_compile_command("set", view_password="v"), "Compile /password=3 v"
        )
        self.assertEqual(
            build_compile_command("set", password="e", view_password="v"),
            "Compile /password=1 v e",
        )

    def test_invalid_password_is_refused(self) -> None:
        for password in ("", "123456789", "with space", 'quote"'):
            with self.assertRaises(EngineError):
                build_compile_command("set", password=password)
