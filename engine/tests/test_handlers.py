from __future__ import annotations

import unittest

from .support import TempHome, ensure_import_path, make_memdata

ensure_import_path()

from fanuc_engine.core.errors import NEED_USER_INPUT, EngineError  # noqa: E402
from fanuc_engine.tools.definitions import TOOL_SPECS  # noqa: E402
from fanuc_engine.tools.handlers import HANDLERS, dispatch  # noqa: E402
from fanuc_engine.tools.spec import READY  # noqa: E402


class ProjectInfoTest(TempHome):
    def test_mnemonic_project(self) -> None:
        target = self.copy_fixture()
        result = dispatch("project_info", {"path": str(target)}, self.context())
        self.assertIn("TEST DATA MACHINE WORKS", result.summary)
        self.assertIn("31i-A PMC(EXT)", result.summary)
        self.assertEqual(result.data["project"]["kind"], "mnemonic")
        self.assertEqual(result.data["project"]["path"], str(target))
        self.assertEqual(result.data["analysis_stage"], "header_structure")
        self.assertEqual(result.data["artefact"]["ladder"]["networks"], 6)
        self.assertEqual(result.data["artefact"]["symbols"]["address_entries"], 3)
        self.assertEqual(len(result.data["project"]["sha256"]), 64)

    def test_binary_project(self) -> None:
        target = make_memdata(self.work / "PMC1.000")
        result = dispatch("project_info", {"path": str(target)}, self.context())
        self.assertEqual(result.data["project"]["kind"], "memdata")
        self.assertEqual(result.data["analysis_stage"], "binary_facts")
        self.assertTrue(any("decompiled" in warning for warning in result.warnings))

    def test_missing_path_is_reported(self) -> None:
        with self.assertRaises(EngineError):
            dispatch("project_info", {"path": str(self.work / "nope.000")}, self.context())

    def test_registration_is_stable_between_calls(self) -> None:
        target = self.copy_fixture()
        context = self.context()
        first = dispatch("project_info", {"path": str(target)}, context)
        second = dispatch("project_info", {"path": str(target)}, context)
        self.assertEqual(first.data["project"]["id"], second.data["project"]["id"])
        self.assertFalse(second.data["project"]["changed_since_last_analysis"])
        self.assertEqual(first.data["project"]["sha256"], second.data["project"]["sha256"])


class DetectControllerTest(TempHome):
    def test_mnemonic_declares_controller(self) -> None:
        target = self.copy_fixture()
        result = dispatch("detect_controller", {"path": str(target)}, self.context())
        self.assertEqual(result.data["pmc_type"], "31i-A PMC(EXT)")
        self.assertEqual(result.data["confidence"], "declared_by_project_header")
        self.assertEqual(result.data["machine"]["maker"], "TEST DATA MACHINE WORKS")
        self.assertIsNone(result.data["needs_user_input"])

    def test_binary_needs_user_input(self) -> None:
        target = make_memdata(self.work / "PMC1.000")
        with self.assertRaises(EngineError) as caught:
            dispatch("detect_controller", {"path": str(target)}, self.context())
        self.assertEqual(caught.exception.code, NEED_USER_INPUT)
        self.assertIn("SYSTEM", caught.exception.hint or "")


class HealthTest(TempHome):
    def test_health_lists_ready_and_planned_tools(self) -> None:
        result = dispatch("engine_health", {}, self.context())
        ready = result.data["catalog"]["ready"]
        self.assertIn("project_info", ready)
        self.assertIn("detect_controller", ready)
        self.assertIn("list_networks", ready)
        self.assertEqual(result.data["catalog"]["ready_count"], 26)
        self.assertEqual(result.data["catalog"]["planned_count"], 0)
        self.assertEqual(result.data["home"]["path"], str(self.home))


class SetModeTest(TempHome):
    def test_mode_switch_through_tool(self) -> None:
        target = self.copy_fixture()
        context = self.context()
        dispatch("project_info", {"path": str(target)}, context)
        result = dispatch(
            "fanuc_set_mode",
            {"path": str(target), "mode": "ADD_FUNCTION", "reason": "add door block"},
            context,
        )
        self.assertEqual(result.data["mode"], "ADD_FUNCTION")
        self.assertEqual(result.data["mode_history"][-1]["to"], "ADD_FUNCTION")


class CatalogConsistencyTest(unittest.TestCase):
    def test_every_ready_tool_has_a_handler(self) -> None:
        ready = [spec for spec in TOOL_SPECS if spec.status == READY]
        for spec in ready:
            self.assertIsNotNone(spec.handler_name, spec.name)
            self.assertIn(spec.handler_name, HANDLERS, spec.name)

    def test_every_handler_is_declared_ready(self) -> None:
        declared = {spec.handler_name for spec in TOOL_SPECS if spec.status == READY}
        for name in HANDLERS:
            self.assertIn(name, declared)

    def test_tool_names_are_unique(self) -> None:
        names = [spec.name for spec in TOOL_SPECS]
        self.assertEqual(len(names), len(set(names)))

    def test_parameters_are_object_schemas(self) -> None:
        for spec in TOOL_SPECS:
            self.assertEqual(spec.parameters.get("type"), "object", spec.name)
            self.assertIn("properties", spec.parameters, spec.name)
            for required in spec.parameters.get("required", []):
                self.assertIn(required, spec.parameters["properties"], spec.name)
