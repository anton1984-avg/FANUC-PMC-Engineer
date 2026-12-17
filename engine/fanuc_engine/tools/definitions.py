"""The FANUC PMC ENGINEER tool catalog.

Only tools with ``status == READY`` are registered in the Harness; planned
entries document the contract and the stage that implements them, and are
reported by ``engine_health`` so the engineer always knows what is missing.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from .spec import PLANNED, READY, ToolSpec

PATH_DESCRIPTION = (
    "Absolute path to the FANUC artefact: a .000 PMC memory image, a .LAD LADDER-III project, "
    "or a mnemonic export (.mne/.txt starting with %@A). Relative paths resolve against the "
    "Harness process directory, so prefer absolute paths."
)

MODES = ["ANALYSIS", "ADD_FUNCTION", "APPROVED_MODIFICATION"]


def _obj(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {
        "type": "object",
        "properties": properties,
        "additionalProperties": False,
    }
    if required:
        schema["required"] = required
    return schema


def _str(description: str, **extra: Any) -> dict[str, Any]:
    return {"type": "string", "description": description, **extra}


def _int(description: str, **extra: Any) -> dict[str, Any]:
    return {"type": "integer", "description": description, **extra}


def _bool(description: str) -> dict[str, Any]:
    return {"type": "boolean", "description": description}


def _enum(description: str, values: list[str]) -> dict[str, Any]:
    return {"type": "string", "enum": values, "description": description}


TOOL_SPECS: list[ToolSpec] = [
    ToolSpec(
        name="engine_health",
        description=(
            "Report the FANUC PMC ENGINEER engine status: version, Python, engine home, detected "
            "LADDER-III installation, safety settings, registered projects, and which catalog tools "
            "are implemented. Call it first when a FANUC tool fails."
        ),
        parameters=_obj({}),
        stage=2,
        status=READY,
        handler_name="engine_health",
        timeout_ms=30_000,
    ),
    ToolSpec(
        name="project_info",
        description=(
            "Open a FANUC PMC artefact and report its identity: kind, size, SHA-256 baseline, declared "
            "PMC type, machine title fields, section layout, network/subprogram/symbol counts, and the "
            "detected LADDER-III installation. Read-only; it registers the project profile so later "
            "calls can compare the project against the recorded baseline."
        ),
        parameters=_obj({"path": _str(PATH_DESCRIPTION)}, ["path"]),
        stage=4,
        status=READY,
        handler_name="project_info",
    ),
    ToolSpec(
        name="detect_controller",
        description=(
            "Determine the PMC type and the machine identification fields declared by the project "
            "header. It never guesses: when the artefact does not declare the controller it returns "
            "NEED_USER_INPUT with the exact question to ask the engineer."
        ),
        parameters=_obj({"path": _str(PATH_DESCRIPTION)}, ["path"]),
        stage=4,
        status=READY,
        handler_name="detect_controller",
    ),
    ToolSpec(
        name="fanuc_set_mode",
        description=(
            "Set the operating mode of a registered project: ANALYSIS (read-only), ADD_FUNCTION "
            "(append-only edits), or APPROVED_MODIFICATION (only the changes the engineer approved). "
            "Writing modes require an explicit reason; the mode and reason are journaled."
        ),
        parameters=_obj(
            {
                "path": _str(PATH_DESCRIPTION),
                "mode": _enum("Target mode.", MODES),
                "reason": _str("Why the project is leaving ANALYSIS. Required for the two writing modes."),
            },
            ["path", "mode"],
        ),
        stage=7,
        status=READY,
        handler_name="fanuc_set_mode",
    ),
    ToolSpec(
        name="list_programs",
        description=(
            "List the ladder subprograms (P-numbers) with their names, comments, and network ranges. "
            "The ladder IR preserves every instruction, including unknown vendor instructions."
        ),
        parameters=_obj(
            {
                "path": _str(PATH_DESCRIPTION),
                "offset": _int("Zero-based index of the first subprogram."),
                "limit": _int("Page size, 1-500."),
            },
            ["path"],
        ),
        stage=5,
        status=PLANNED,
        timeout_ms=120_000,
    ),
    ToolSpec(
        name="list_networks",
        description=(
            "List ladder networks with their subprogram, first instruction mnemonic, coil address, and "
            "comment. Bounded output; use get_network for the full instruction list."
        ),
        parameters=_obj(
            {
                "path": _str(PATH_DESCRIPTION),
                "program": _str("Limit to one subprogram: 'P2500', '2500', or a subprogram name."),
                "offset": _int("Zero-based index of the first network."),
                "limit": _int("Page size, 1-500."),
            },
            ["path"],
        ),
        stage=5,
        status=PLANNED,
    ),
    ToolSpec(
        name="get_network",
        description=(
            "Return one network exactly as LADDER-III represents it: every instruction line, operands, "
            "symbols, comments, and special instructions kept verbatim (including instructions the "
            "parser does not interpret)."
        ),
        parameters=_obj(
            {
                "path": _str(PATH_DESCRIPTION),
                "network": _str("Network number as shown by LADDER-III: 'N01917', '1917', or 1917."),
                "program": _str("Disambiguate by subprogram when network numbers restart inside a subprogram."),
            },
            ["path", "network"],
        ),
        stage=5,
        status=PLANNED,
    ),
    ToolSpec(
        name="search_address",
        description=(
            "Find every occurrence of a PMC address (bit or byte, e.g. R5310.4, X19.5, Y16.0, K71.0) "
            "across the ladder, with subprogram, network, instruction, and symbol/comment. Supports "
            "exact and prefix matching."
        ),
        parameters=_obj(
            {
                "path": _str(PATH_DESCRIPTION),
                "address": _str("PMC address, e.g. 'R5310.4' or 'R5310'."),
                "match": _enum("exact: same address; prefix: the byte and all its bits.", ["exact", "prefix"]),
                "include_comments": _bool("Also match the address inside comments and symbols."),
            },
            ["path", "address"],
        ),
        stage=5,
        status=PLANNED,
    ),
    ToolSpec(
        name="find_coil_references",
        description=(
            "Find every coil, SET/RESET, timer/counter output, or data write that drives an address, "
            "with the enabling condition count. This is the first check before reusing an address."
        ),
        parameters=_obj(
            {
                "path": _str(PATH_DESCRIPTION),
                "address": _str("PMC address driven by the coil, e.g. 'Y16.0'."),
            },
            ["path", "address"],
        ),
        stage=5,
        status=PLANNED,
    ),
    ToolSpec(
        name="trace_signal",
        description=(
            "Trace a signal through the ladder: upstream (what drives it) or downstream (what it "
            "enables), following contacts, coils, and SET/RESET pairs up to a depth limit. Reports "
            "cycles and unresolved vendor instructions instead of guessing."
        ),
        parameters=_obj(
            {
                "path": _str(PATH_DESCRIPTION),
                "address": _str("PMC address to trace."),
                "direction": _enum("Trace direction.", ["upstream", "downstream", "both"]),
                "depth": _int("Maximum graph depth, 1-12."),
            },
            ["path", "address"],
        ),
        stage=5,
        status=PLANNED,
    ),
    ToolSpec(
        name="analyze_dependencies",
        description=(
            "Build the network-level dependency graph of the project (or of one address) from coils, "
            "contacts and SET/RESET: every read address of a network contributes to every written "
            "address of that network. Returns nodes, edges, readers, writers, external inputs, and "
            "addresses written from more than one network."
        ),
        parameters=_obj(
            {
                "path": _str(PATH_DESCRIPTION),
                "address": _str("Focus address; omit for the whole-project summary."),
                "limit": _int("Maximum edges returned, 1-5000."),
            },
            ["path"],
        ),
        stage=5,
        status=PLANNED,
    ),
    ToolSpec(
        name="find_free_addresses",
        description=(
            "Propose candidate free addresses of a given kind and report the evidence class for each: "
            "physically free (only for points recorded in the verified I/O registry), logically unused, "
            "reserved, or unconfirmed. Also reports X/Y addresses used in the ladder but absent from the "
            "verified I/O map (`used_unconfirmed`)."
        ),
        parameters=_obj(
            {
                "path": _str(PATH_DESCRIPTION),
                "kind": _enum(
                    "Address kind.",
                    ["X", "Y", "R", "K", "T", "C", "D", "F", "G", "E", "A", "TMB", "DIFU"],
                ),
                "start": _str("First address to inspect, e.g. 'X19.0'."),
                "count": _int("How many candidates to return, 1-200."),
                "purpose": _str("What the address will be used for; stored in the change plan."),
            },
            ["path", "kind"],
        ),
        stage=7,
        status=PLANNED,
    ),
    ToolSpec(
        name="analyze_m_codes",
        description=(
            "Analyze M-function handling: DECB format parameters are interpreted as format "
            "specifications (0001/0002/0004 and 0nnX), producing explicit decoded ranges and dead zones "
            "per path; reports declared and used M codes, FIN logic, and conflicts. With find_free it "
            "proposes only codes inside a decoded range whose bit is unused."
        ),
        parameters=_obj(
            {
                "path": _str(PATH_DESCRIPTION),
                "m_code": _int("Inspect one M code, e.g. 750."),
                "find_free": _bool("Propose free M codes instead of listing declared ones."),
                "count": _int("How many free candidates to return, 1-200."),
                "limit": _int("Maximum declared M codes in the summary, 1-500."),
            },
            ["path"],
        ),
        stage=7,
        status=PLANNED,
        timeout_ms=180_000,
    ),
    ToolSpec(
        name="password_status",
        description=(
            "Read-only PMC ladder password status for a .000 image. Uses only registered, verified "
            "type layouts; reports each slot as not_set, decoded, set_unreadable, protected_basis_mismatch "
            "or unknown_layout. Registered: 0i Mate-D PMC/L, 0i-D PMC, 0i-D PMC/L. Decoding requires a "
            "calibrated basis JSON (see docs/PASSWORD_BASIS.md: base = block for '00000000', 56 "
            "char-major vectors) and never guesses a password. If no layout is registered, reports "
            "that honestly and does not invent offsets."
        ),
        parameters=_obj(
            {
                "path": _str("PMC memory image (.000..004)."),
                "pmc_type": _str("PMC type whose registered layout should be used, e.g. '0i Mate-D PMC/L'."),
                "layout": _str("Registered layout name (alternative to pmc_type)."),
                "layout_file": _str("Optional JSON with additional verified layouts."),
                "basis_path": _str("Optional calibrated basis JSON (16-byte base + 56 vectors)."),
            },
            ["path"],
        ),
        stage=8,
        status=PLANNED,
    ),
    ToolSpec(
        name="password_update",
        description=(
            "Set, change or remove the ladder password through the documented LADDER-III "
            "`Compile /password=...` command and export a NEW image. Builds a fresh project from the "
            "baseline (Import /MemData + DeCompile), checks it is non-empty, applies the supplied "
            "mnemonic as a partial merge plus its %@2 symbols, and compiles/exports in one session so "
            "the baseline memory size is preserved. A protected baseline is opened with the password "
            "read by password_status or supplied as baseline_password. Rejects an image whose size "
            "differs from the baseline unless allow_size_mismatch is set. Requires `confirm: true`; "
            "removal is verified by a DeCompile without a password."
        ),
        parameters=_obj(
            {
                "path": _str("Mnemonic export used for analysis (absolute path)."),
                "baseline": _str("Station .000 image that defines the working project."),
                "action": _enum("Protection action.", ["set", "remove"]),
                "password": _str("New view+edit password (1..8 printable characters)."),
                "view_password": _str("View-only password (1..8 printable characters)."),
                "baseline_password": _str(
                    "Password of the baseline image when it is protected and password_status cannot read it."
                ),
                "output_path": _str("New .000 image to write; must be outside the baseline folder."),
                "confirm": _bool("Must be true: the engineer explicitly approved changing protection."),
                "pmc_type": _str("PMC type for the working project (defaults to the mnemonic %@0 field 4)."),
                "verify": _bool("Verify removal by decompiling the result without a password (default true)."),
                "allow_size_mismatch": _bool(
                    "Keep an output image whose size differs from the baseline (diagnostics only; default false)."
                ),
            },
            ["path", "baseline", "action", "output_path", "confirm"],
        ),
        stage=8,
        status=PLANNED,
        timeout_ms=600_000,
    ),
    ToolSpec(
        name="password_unlock",
        description=(
            "Remove the password from a COPY of a PMC image by writing the verified empty-slot area "
            "(two 32-byte slots plus the registered tail) for a registered layout, or copying the full "
            "68-byte area from a no-password donor of the same type. Requires `confirm: true`; never "
            "modifies the source and refuses writes inside the source folder. Unknown types are refused "
            "instead of guessing offsets."
        ),
        parameters=_obj(
            {
                "path": _str("Protected PMC memory image (.000..004)."),
                "output_path": _str("New image file outside the source folder."),
                "confirm": _bool("Must be true: the engineer explicitly approved removal."),
                "pmc_type": _str("PMC type used for layout selection and optional DeCompile verification."),
                "layout": _str("Registered layout name (alternative to pmc_type)."),
                "layout_file": _str("Optional JSON with additional verified layouts."),
                "donor": _str("Optional no-password image of the same type to copy slots from."),
                "verify": _bool("Verify the patched copy by DeCompile without password (default true)."),
                "overwrite": _bool("Allow replacing an existing output file (default false)."),
            },
            ["path", "output_path", "confirm"],
        ),
        stage=8,
        status=PLANNED,
        timeout_ms=600_000,
    ),
    ToolSpec(
        name="pmc_reference",
        description=(
            "Read-only FANUC PMC ladder reference from the embedded knowledge base (commands, "
            "addresses, functional instructions, signals, parameters). Query by `sub` (SUB number -> "
            "instruction name), `address` + `pmc_type` (range check), `pmc_type` (address ranges), "
            "or `topic` (basic/functions/addresses/signals/system_relay/pmc_params/mstb_params). "
            "Sourced from the FANUC PMC programming/parameter manuals; changes nothing."
        ),
        parameters=_obj(
            {
                "sub": _int("SUB number of a functional instruction to look up."),
                "address": _str("PMC address to check against a PMC type range, e.g. 'R1500.0'."),
                "pmc_type": _str("PMC type for address-range lookup, e.g. '0i-F PMC/L' or '0i-D PMC'."),
                "topic": _enum(
                    "Reference section.",
                    ["basic", "functions", "addresses", "signals", "system_relay", "pmc_params", "mstb_params"],
                ),
            },
            [],
        ),
        stage=8,
        status=PLANNED,
    ),
    ToolSpec(
        name="record_verification",
        description=(
            "Persist an engineering fact that a text export cannot prove: a confirmed physical I/O point, "
            "an M code observed on the machine, or a measured timing. Preflight consumes these facts "
            "instead of blanket overrides. `evidence` must say how it was confirmed."
        ),
        parameters=_obj(
            {
                "path": _str("Mnemonic export / project artefact used for analysis (absolute path)."),
                "kind": _enum("Fact kind.", ["io_point", "m_code", "timing"]),
                "data": {
                    "type": "object",
                    "additionalProperties": True,
                    "description": (
                        "io_point: {address, evidence}; m_code: {m_code, path, address}; "
                        "timing: {timer, value_ms, reason}."
                    ),
                },
                "evidence": _str("How the fact was confirmed (PMC screen, observed bit, measurement)."),
            },
            ["path", "kind", "data", "evidence"],
        ),
        stage=7,
        status=PLANNED,
    ),
    ToolSpec(
        name="preflight_change",
        description=(
            "Run the preflight checklist on a change design before planning: DECB range coverage of M codes "
            "(dead zones block), decoded-bit availability, FIN presence for every path, physical I/O "
            "confirmation (verified facts registry), keep-relay symbol occupancy, existing coil conflicts, "
            "alarm/message classification, start-vs-motion gating, safety-signal usage, timing records, "
            "M-code verification, FIN branch content and anchor ambiguity. Returns blocking errors and "
            "warnings; changes nothing."
        ),
        parameters=_obj(
            {
                "path": _str("Mnemonic export used for analysis (absolute path)."),
                "design": {
                    "type": "object",
                    "additionalProperties": True,
                    "description": "Structured change design (same keys as propose_change).",
                },
            },
            ["path", "design"],
        ),
        stage=7,
        status=PLANNED,
    ),
    ToolSpec(
        name="propose_change",
        description=(
            "Run the preflight checklist and render a change design into an engine plan: resolves anchors "
            "by instruction, network label, coil or content (never by line number), builds the mnemonic "
            "patch and symbol CSV, and returns plan_id, diff, checks, and approval instructions. Preflight "
            "blocks out-of-range M codes, unconfirmed I/O, occupied keep relays, coil conflicts, missing "
            "FIN, alarms used as messages and cycle-gated motion. Design keys: request; allow_unconfirmed_io; "
            "allow_existing_outputs; allow_existing_k; allow_alarm_outputs; allow_reuse_m; "
            "allow_unverified_m; fin_signal; timings; m_codes; "
            "add_subprogram {number,name,comment,networks:[{instructions:[{mnemonic,operand,symbol,"
            "comment,sub_code,sub_name,extra:[{value,symbol,comment}]}]}]}; append_networks "
            "[{subprogram,after_network,networks}]; insert_instructions [{network,after:{mnemonic,"
            "operand,symbol},instructions}]; symbols [{address,symbol,comment,allow_existing}]."
        ),
        parameters=_obj(
            {
                "path": _str("Mnemonic export used for analysis (absolute path)."),
                "baseline": _str("Absolute path to the station .000 memory image the working copy is built from."),
                "design": {
                    "type": "object",
                    "additionalProperties": True,
                    "description": "Structured change design (see the tool description for its keys).",
                },
                "pmc_type": _str("Override the PMC type; defaults to the type declared in the mnemonic."),
            },
            ["path", "baseline", "design"],
        ),
        stage=7,
        status=PLANNED,
        timeout_ms=600_000,
    ),
    ToolSpec(
        name="apply_change",
        description=(
            "Apply an approved change plan to a working copy: verify the approval token, back up, "
            "merge with /sysmerge=2 comments, compile, export, decompile the new image, compare "
            "subprograms, headers, messages, I/O modules and the symbol table (no losses), and check "
            "one coil per new output. On any error the working copy is rolled back; the station file "
            "is never written."
        ),
        parameters=_obj(
            {
                "path": _str("Mnemonic export used for analysis (absolute path)."),
                "plan_id": _str("Plan id returned by propose_change."),
                "approval_token": _str("Token produced by the engineer's out-of-band approval."),
            },
            ["path", "plan_id", "approval_token"],
        ),
        stage=8,
        status=PLANNED,
        timeout_ms=300_000,
    ),
    ToolSpec(
        name="validate_project",
        description=(
            "Static validation of a project or working copy: structural integrity, duplicate coils, "
            "address conflicts, unknown instructions in touched areas, M-code/FIN consistency, and "
            "Minimal Change Mode violations (modified existing networks without approval)."
        ),
        parameters=_obj(
            {
                "path": _str(PATH_DESCRIPTION),
                "target": _enum("Project state to validate.", ["baseline", "working_copy"]),
                "baseline": _str("Station .000 image; required when target=working_copy."),
            },
            ["path"],
        ),
        stage=9,
        status=PLANNED,
    ),
    ToolSpec(
        name="compile_project",
        description=(
            "Compile the working copy with the installed LADDER-III batch mode and parse ERRORLOG.TXT "
            "into structured errors and warnings tied to subprograms and networks. A real vendor "
            "compilation only - the engine never simulates one."
        ),
        parameters=_obj(
            {
                "path": _str("Mnemonic export used for analysis (absolute path)."),
                "baseline": _str("Absolute path to the station .000 image that defines the working copy."),
            },
            ["path", "baseline"],
        ),
        stage=9,
        status=PLANNED,
        timeout_ms=300_000,
    ),
    ToolSpec(
        name="compare_projects",
        description=(
            "Compare two mnemonic exports or a baseline and a new image at subprogram level (network "
            "numbers float between builds, so comparison ignores N-numbers and reports content diffs, "
            "added/removed subprograms, and symbol-table changes)."
        ),
        parameters=_obj(
            {
                "path_a": _str("Baseline artefact path."),
                "path_b": _str("Compared artefact path."),
            },
            ["path_a", "path_b"],
        ),
        stage=9,
        status=PLANNED,
    ),
    ToolSpec(
        name="export_report",
        description=(
            "Write an engineering report (Markdown or JSON) for the project: technical passport, "
            "address map, dependencies, M codes, change history, validation and compilation results. "
            "Secret values are never written to reports."
        ),
        parameters=_obj(
            {
                "path": _str(PATH_DESCRIPTION),
                "report": _enum(
                    "Report kind.",
                    ["project", "addresses", "dependencies", "m_codes", "changes", "validation"],
                ),
                "format": _enum("Output format.", ["markdown", "json"]),
                "out_path": _str("Optional output file; defaults to the engine project directory."),
            },
            ["path", "report"],
        ),
        stage=9,
        status=PLANNED,
    ),
    ToolSpec(
        name="search_text",
        description=(
            "Search symbols, comments, subprogram names, and instruction mnemonics in the project text "
            "(regex-optional), returning bounded matches with subprogram and network context."
        ),
        parameters=_obj(
            {
                "path": _str(PATH_DESCRIPTION),
                "query": _str("Text or regular expression to find."),
                "regex": _bool("Interpret query as a regular expression."),
                "limit": _int("Maximum matches, 1-200."),
            },
            ["path", "query"],
        ),
        stage=5,
        status=PLANNED,
    ),
]

# Tools implemented by the ladder parser / address analysis (stage 5). Keeping
# the switch in one place makes the catalog status impossible to forget: a tool
# becomes visible to the model only when its handler is in `HANDLERS`.
_IMPLEMENTED = {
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
    "preflight_change",
    "propose_change",
    "apply_change",
    "compile_project",
    "validate_project",
    "compare_projects",
    "export_report",
    "pmc_reference",
}

TOOL_SPECS = [
    replace(spec, status=READY, handler_name=spec.name) if spec.name in _IMPLEMENTED else spec
    for spec in TOOL_SPECS
]
