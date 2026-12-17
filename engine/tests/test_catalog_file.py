from __future__ import annotations

import json
import unittest

from .support import ENGINE_ROOT, ensure_import_path

ensure_import_path()

from fanuc_engine.tools.definitions import TOOL_SPECS  # noqa: E402
from fanuc_engine.tools.spec import build_catalog  # noqa: E402


class CatalogFileTest(unittest.TestCase):
    """The installed bundle must ship the catalog generated from the engine."""

    def test_package_catalog_is_current(self) -> None:
        catalog_path = ENGINE_ROOT.parent / "package" / "tools.json"
        self.assertTrue(catalog_path.exists(), "package/tools.json is missing")
        stored = json.loads(catalog_path.read_text(encoding="utf-8"))
        self.assertEqual(stored, build_catalog(TOOL_SPECS))

    def test_ready_tools_are_a_subset_of_the_catalog(self) -> None:
        catalog_path = ENGINE_ROOT.parent / "package" / "tools.json"
        stored = json.loads(catalog_path.read_text(encoding="utf-8"))
        ready = {tool["name"] for tool in stored["tools"] if tool["status"] == "ready"}
        self.assertEqual(
            ready,
            {
                "engine_health",
                "project_info",
                "detect_controller",
                "fanuc_set_mode",
                "list_programs",
                "list_networks",
                "get_network",
                "search_address",
                "find_coil_references",
                "trace_signal",
                "analyze_dependencies",
                "search_text",
                "analyze_m_codes",
                "find_free_addresses",
                "record_verification",
                "password_status",
                "password_update",
                "password_unlock",
                "pmc_reference",
                "preflight_change",
                "propose_change",
                "apply_change",
                "compile_project",
                "validate_project",
                "compare_projects",
                "export_report",
            },
        )
