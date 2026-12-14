from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from .support import ensure_import_path

ensure_import_path()

from fanuc_engine.core.fsutil import (  # noqa: E402
    atomic_write_text,
    decode_text,
    is_under,
    redact_secrets,
    sha256_file,
    stable_dir_name,
)


class RedactionTest(unittest.TestCase):
    def test_nested_secrets_are_masked(self) -> None:
        payload = {
            "project": "PMC1",
            "password": "secret",
            "llm": {"api_key": "sk-123", "model": "local", "nested": {"token": "abc"}},
            "list": [{"credential": "x"}],
        }
        clean = redact_secrets(payload)
        self.assertEqual(clean["password"], "***redacted***")
        self.assertEqual(clean["llm"]["api_key"], "***redacted***")
        self.assertEqual(clean["llm"]["nested"]["token"], "***redacted***")
        self.assertEqual(clean["list"][0]["credential"], "***redacted***")
        self.assertEqual(clean["llm"]["model"], "local")
        self.assertEqual(clean["project"], "PMC1")


class DecodeTest(unittest.TestCase):
    def test_utf8_and_cp1251(self) -> None:
        text, encoding = decode_text("Дверь открыта".encode("utf-8"))
        self.assertEqual((text, encoding), ("Дверь открыта", "utf-8"))
        text, encoding = decode_text("Дверь открыта".encode("cp1251"))
        self.assertEqual((text, encoding), ("Дверь открыта", "cp1251"))

    def test_bom_is_stripped(self) -> None:
        text, encoding = decode_text(b"\xef\xbb\xbf%@A")
        self.assertEqual(text, "%@A")
        self.assertEqual(encoding, "utf-8-sig")


class AtomicWriteTest(unittest.TestCase):
    def test_replaces_existing_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "nested" / "file.txt"
            atomic_write_text(target, "first")
            atomic_write_text(target, "second")
            self.assertEqual(target.read_text(encoding="utf-8"), "second")
            self.assertEqual([p.name for p in target.parent.iterdir()], ["file.txt"])


class PathTest(unittest.TestCase):
    def test_is_under(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            self.assertTrue(is_under(Path(temp) / "a" / "b.txt", temp))
            self.assertFalse(is_under(temp, Path(temp) / "a"))

    def test_stable_dir_name_is_ascii_and_stable(self) -> None:
        first = stable_dir_name(r"C:\Users\user\Documents\PMC1.000")
        second = stable_dir_name(r"C:\Users\user\Documents\PMC1.000")
        self.assertEqual(first, second)
        self.assertNotIn("user", first)
        self.assertIn("PMC1", first)


class Sha256Test(unittest.TestCase):
    def test_matches_hashlib(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "blob.bin"
            payload = bytes(range(256)) * 10
            target.write_bytes(payload)
            self.assertEqual(sha256_file(target), hashlib.sha256(payload).hexdigest())
