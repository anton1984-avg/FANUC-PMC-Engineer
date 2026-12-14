from __future__ import annotations

import unittest

from .support import TempHome, ensure_import_path, make_memdata

ensure_import_path()

from fanuc_engine.core.errors import INVALID_ARGS, NEED_USER_INPUT, EngineError  # noqa: E402
from fanuc_engine.tools.handlers import dispatch  # noqa: E402


class LadderToolsTest(TempHome):
    def setUp(self) -> None:
        super().setUp()
        self.target = self.copy_fixture()
        self.context = self.context()

    def call(self, tool: str, **args):
        return dispatch(tool, {"path": str(self.target), **args}, self.context)

    def test_list_programs(self) -> None:
        result = self.call("list_programs")
        self.assertEqual(result.data["total"], 2)
        labels = [item["label"] for item in result.data["items"]]
        self.assertEqual(labels, ["MAIN", "P100"])
        self.assertEqual(result.data["items"][1]["networks"], 5)
        self.assertIn("2 program(s)", result.summary)

    def test_list_networks_all_and_filtered(self) -> None:
        all_networks = self.call("list_networks")
        self.assertEqual(all_networks.data["total"], 6)
        filtered = self.call("list_networks", program="P100")
        self.assertEqual(filtered.data["total"], 5)
        self.assertEqual(filtered.data["items"][0]["network"], "N00002:")

    def test_get_network(self) -> None:
        result = self.call("get_network", network="N00004")
        network = result.data["network"]
        self.assertEqual(network["subprogram"], 100)
        self.assertEqual(network["coil"], "Y16.0")
        self.assertEqual(len(result.data["instructions"]), 2)
        self.assertEqual(result.data["instructions"][0]["mnemonic"], "RD")
        self.assertTrue(result.data["instructions"][0]["raw_lines"])

    def test_search_address_with_symbol(self) -> None:
        result = self.call("search_address", address="X19.5")
        self.assertEqual(result.data["counts"]["reads"], 1)
        self.assertEqual(result.data["counts"]["writes"], 0)
        self.assertEqual(result.data["symbol_table"]["address"], "X0019.5")
        self.assertIn("1 read(s)", result.summary)

    def test_search_address_unknown_is_not_error(self) -> None:
        result = self.call("search_address", address="R5310.4")
        self.assertEqual(result.data["counts"]["reads"], 1)
        self.assertIsNone(result.data["symbol_table"])
        self.assertTrue(result.warnings)

    def test_search_address_rejects_program_reference(self) -> None:
        with self.assertRaises(EngineError) as caught:
            self.call("search_address", address="P2500")
        self.assertEqual(caught.exception.code, INVALID_ARGS)

    def test_find_coil_references(self) -> None:
        result = self.call("find_coil_references", address="Y16.0")
        self.assertEqual(result.data["count"], 1)
        self.assertEqual(result.data["writers"][0]["enabled_by"], ["R5310.4"])
        self.assertEqual(result.data["writers"][0]["conditions"], 1)
        empty = self.call("find_coil_references", address="R5310.4")
        self.assertEqual(empty.data["count"], 1)
        none = self.call("find_coil_references", address="R5310.0")
        self.assertEqual(none.data["count"], 0)
        self.assertTrue(none.warnings)

    def test_trace_signal(self) -> None:
        result = self.call("trace_signal", address="R5310.4", direction="downstream", depth=2)
        addresses = [node["address"] for node in result.data["graph"]["downstream"]["nodes"]]
        self.assertIn("Y16.0", addresses)
        self.assertGreaterEqual(result.data["counts"]["writers"], 1)

    def test_analyze_dependencies(self) -> None:
        result = self.call("analyze_dependencies", limit=10)
        self.assertGreaterEqual(result.data["index"]["distinct_addresses"], 4)
        focus = self.call("analyze_dependencies", address="Y16.0")
        self.assertEqual(len(focus.data["focus"]["writers"]), 1)
        self.assertIn("Dependencies for Y16.0", focus.summary)

    def test_search_text(self) -> None:
        result = self.call("search_text", query="DOOR")
        self.assertGreaterEqual(len(result.data["matches"]), 2)
        kinds = {match["kind"] for match in result.data["matches"]}
        self.assertIn("instruction", kinds)

    def test_get_network_unknown(self) -> None:
        with self.assertRaises(EngineError) as caught:
            self.call("get_network", network="N99999")
        self.assertEqual(caught.exception.code, INVALID_ARGS)

    def test_binary_project_is_refused(self) -> None:
        target = make_memdata(self.work / "PMC1.000")
        with self.assertRaises(EngineError) as caught:
            dispatch("list_networks", {"path": str(target)}, self.context)
        self.assertEqual(caught.exception.code, NEED_USER_INPUT)
        self.assertIn("mnemonic", (caught.exception.hint or "").lower())

    def test_reading_tools_refresh_the_project_profile(self) -> None:
        self.call("list_programs")
        record = self.context.store.load(self.target)
        self.assertIsNotNone(record)
        self.assertEqual(record["analysis"]["stage"], "instruction_ir")
        self.assertEqual(record["analysis"]["networks"], 6)
