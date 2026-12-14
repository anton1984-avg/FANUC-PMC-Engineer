from __future__ import annotations

import unittest

from .support import TempHome, ensure_import_path, make_memdata

ensure_import_path()

from fanuc_engine.core.config import Config  # noqa: E402
from fanuc_engine.core.errors import MODE_FORBIDDEN, PROJECT_NOT_FOUND, EngineError  # noqa: E402
from fanuc_engine.core.state import ProjectStore, classify_path, profile_facts, resolve_path  # noqa: E402


class ConfigTest(TempHome):
    def test_defaults_and_persistence(self) -> None:
        config = Config.load()
        self.assertEqual(config.get("modes.default"), "ANALYSIS")
        self.assertTrue(config.get("safety.require_human_approval"))
        self.assertEqual(config.get("llm.mode"), "off")
        config.set("llm.mode", "local")
        config.set("ladder3.timeout_s", 120)
        reloaded = Config.load()
        self.assertEqual(reloaded.get("llm.mode"), "local")
        self.assertEqual(reloaded.get("ladder3.timeout_s"), 120)
        self.assertEqual(reloaded.get("safety.allow_compile"), True)
        self.assertTrue((self.home / "config.json").exists())

    def test_home_is_isolated(self) -> None:
        config = Config.load()
        self.assertEqual(str(config.home), str(self.home))


class ClassifyTest(TempHome):
    def test_mnemonic_fixture(self) -> None:
        target = self.copy_fixture()
        kind, evidence = classify_path(target)
        self.assertEqual(kind, "mnemonic")
        self.assertTrue(evidence)

    def test_memdata_fixture(self) -> None:
        target = make_memdata(self.work / "PMC1.000")
        kind, _ = classify_path(target)
        self.assertEqual(kind, "memdata")

    def test_missing_file(self) -> None:
        with self.assertRaises(EngineError) as caught:
            classify_path(self.work / "missing.000")
        self.assertEqual(caught.exception.code, PROJECT_NOT_FOUND)

    def test_relative_path_resolves_against_cwd(self) -> None:
        resolved = resolve_path("sample.mne", str(self.work))
        self.assertEqual(resolved, (self.work / "sample.mne").resolve())


class ProjectStoreTest(TempHome):
    def setUp(self) -> None:
        super().setUp()
        self.config = self.config()
        self.store = ProjectStore(self.config)
        self.target = self.copy_fixture()
        self.facts = profile_facts(self.target)
        self.record = self.store.upsert(self.target, {**self.facts, "kind": "mnemonic"}, {"stage": "header_structure"})

    def test_registration_defaults_to_analysis(self) -> None:
        self.assertEqual(self.record["mode"], "ANALYSIS")
        self.assertEqual(self.record["kind"], "mnemonic")
        self.assertFalse(self.record["changed_since_last_analysis"])
        self.assertTrue((self.home / "projects").exists())

    def test_mode_requires_reason_for_writes(self) -> None:
        with self.assertRaises(EngineError) as caught:
            self.store.set_mode(self.target, "ADD_FUNCTION", None)
        self.assertEqual(caught.exception.code, MODE_FORBIDDEN)
        updated = self.store.set_mode(self.target, "ADD_FUNCTION", "add P2500 door block")
        self.assertEqual(updated["mode"], "ADD_FUNCTION")
        self.assertEqual(updated["mode_history"][-1]["to"], "ADD_FUNCTION")
        self.assertEqual(self.store.require_write_mode(self.target)["mode"], "ADD_FUNCTION")

    def test_unknown_mode_is_rejected(self) -> None:
        with self.assertRaises(EngineError) as caught:
            self.store.set_mode(self.target, "BYPASS_SAFETY", "nope")
        self.assertEqual(caught.exception.code, MODE_FORBIDDEN)

    def test_changed_hash_marks_project_as_changed(self) -> None:
        changed = dict(self.facts)
        changed["sha256"] = "0" * 64
        record = self.store.upsert(self.target, {**changed, "kind": "mnemonic"})
        self.assertTrue(record["changed_since_last_analysis"])

    def test_unregistered_project_cannot_switch_mode(self) -> None:
        other = make_memdata(self.work / "OTHER.000")
        with self.assertRaises(EngineError) as caught:
            self.store.set_mode(other, "APPROVED_MODIFICATION", "x")
        self.assertEqual(caught.exception.code, PROJECT_NOT_FOUND)
