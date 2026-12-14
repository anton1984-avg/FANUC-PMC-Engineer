"""Declarative change plans and the mnemonic patch they produce.

A plan is built from a structured design (the model designs it after analysis;
the engine validates and renders it). Editing a ladder is text insertion into
the affected subprograms, exactly as LADDER-III merges them:

* a new subprogram is rendered as a complete ``SP ... SPE`` block;
* appended networks are rendered after an existing network;
* instruction insertions are placed after a matched anchor instruction, never
  after a line number, because numbering floats between builds.

The merge file contains only the affected subprograms plus the project header
sections (``%@A``, ``%@0``, ``%@1``) - the format confirmed against the
installed LADDER-III. Everything else in the project stays untouched.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..address_analyzer.addresses import parse_address
from ..address_analyzer.index import AddressIndex
from ..core.errors import INVALID_ARGS, EngineError
from ..ladder_ir.model import Instruction, Network, Program, Subprogram

MNEMONIC_RE = re.compile(r"^[A-Z][A-Z0-9.]{0,10}$")
SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"
SEVERITY_INFO = "info"


def _now() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def _comment_part(symbol: str, comment: str) -> str:
    if not symbol and not comment:
        return ""
    text = comment.replace('"', '""')
    if symbol:
        return f';({symbol:<8})   "{text}"'
    return f';"{text}"'


def render_instruction(spec: dict[str, Any]) -> list[str]:
    mnemonic = str(spec.get("mnemonic", "")).upper().strip()
    if not MNEMONIC_RE.match(mnemonic):
        raise EngineError(INVALID_ARGS, f"invalid mnemonic {spec.get('mnemonic')!r}")
    symbol = str(spec.get("symbol", "") or "")
    comment = str(spec.get("comment", "") or "")
    if mnemonic == "SUB":
        code = spec.get("sub_code")
        if isinstance(code, bool) or not isinstance(code, int):
            raise EngineError(INVALID_ARGS, "SUB instructions require an integer `sub_code`")
        name = str(spec.get("sub_name", "") or "")
        first = f"{'        '}{'SUB':<11}{str(code):<8}" + (f"; {name}" if name else "")
    else:
        operand = str(spec.get("operand", "") or "")
        first = f"{'        '}{mnemonic:<11}{operand:<8}" + _comment_part(symbol, comment)
    lines = [first]
    for extra in spec.get("extra", []) or []:
        if not isinstance(extra, dict):
            raise EngineError(INVALID_ARGS, "each extra operand must be an object")
        value = str(extra.get("value", "")).strip()
        if not value:
            raise EngineError(INVALID_ARGS, "extra operand `value` must not be empty")
        extra_symbol = str(extra.get("symbol", "") or "")
        extra_comment = str(extra.get("comment", "") or "")
        lines.append(f"{'':19}{value:<8}" + _comment_part(extra_symbol, extra_comment))
    return lines


def render_network(number: int, instructions: list[dict[str, Any]]) -> list[str]:
    if not instructions:
        raise EngineError(INVALID_ARGS, "a network must contain at least one instruction")
    rendered: list[str] = []
    for index, spec in enumerate(instructions):
        lines = render_instruction(spec)
        if index == 0:
            # The first line carries the network label; the eight-space
            # instruction indent becomes the label field.
            lines[0] = f"N{number:05d}: " + lines[0][8:]
        rendered.extend(lines)
    return rendered


def _select_network(program: Program, item: dict[str, Any]) -> Network:
    """Resolve the insertion network by label or by content (never by a bare operand)."""
    from ..core.errors import INVALID_ARGS, EngineError

    label = str(item.get("network", "") or "").strip().rstrip(":")
    if label:
        candidates = [network for network in program.all_networks() if network.label.rstrip(":") == label]
        if len(candidates) != 1:
            raise EngineError(
                INVALID_ARGS,
                f"network {item.get('network')!r} matched {len(candidates)} network(s)",
                hint="Network labels are unique in an export; check the label or use network_by.",
            )
        return candidates[0]
    selector = item.get("network_by")
    if not isinstance(selector, dict):
        raise EngineError(
            INVALID_ARGS,
            "each insertion needs `network` or `network_by` {coil|contains|instruction}",
        )
    coil = str(selector.get("coil", "") or "").strip()
    contains = str(selector.get("contains", "") or "").strip().upper()
    instruction = str(selector.get("instruction", "") or "").strip().upper()
    matches: list[Network] = []
    for network in program.all_networks():
        if coil and network.coil_address != coil:
            continue
        if contains:
            block_lines = [network.raw_header]
            for candidate in network.instructions:
                block_lines.extend(candidate.raw_lines)
            if contains not in "\n".join(block_lines).upper():
                continue
        if instruction:
            parts = instruction.split(None, 1)
            mnemonic = parts[0]
            operand = parts[1].strip() if len(parts) > 1 else ""
            if not any(
                candidate.mnemonic.upper() == mnemonic and (not operand or candidate.operand == operand)
                for candidate in network.instructions
            ):
                continue
        matches.append(network)
    if len(matches) != 1:
        raise EngineError(
            INVALID_ARGS,
            f"network selector matched {len(matches)} network(s)",
            hint="A selector must identify exactly one network; add `coil`, `contains` or `instruction`.",
            details={"selector": selector, "networks": [network.label for network in matches][:20]},
        )
    return matches[0]


def _instruction_end(instruction: Instruction) -> int:
    return instruction.line_number + max(1, len(instruction.raw_lines)) - 1


def _network_matches(network: Network, match: dict[str, Any]) -> Instruction:
    mnemonic = str(match.get("mnemonic", "")).upper().strip()
    operand = str(match.get("operand", "") or "").strip()
    symbol = str(match.get("symbol", "") or "").strip()
    candidates = [
        instruction
        for instruction in network.instructions
        if instruction.mnemonic.upper() == mnemonic
        and (not operand or instruction.operand == operand)
        and (not symbol or instruction.symbol == symbol)
    ]
    if not candidates:
        raise EngineError(
            INVALID_ARGS,
            f"anchor instruction {mnemonic} {operand} not found in network {network.label}",
            hint="Match on mnemonic and operand exactly as the source prints them.",
        )
    if len(candidates) > 1:
        raise EngineError(
            INVALID_ARGS,
            f"anchor instruction {mnemonic} {operand} is ambiguous in network {network.label} ({len(candidates)} matches)",
            hint="Add `symbol` or choose another anchor line.",
        )
    return candidates[0]


def renumber_block(lines: list[str]) -> list[str]:
    """Renumber network labels inside one subprogram block from N00001.

    A partial merge file is written in the program-separated form LADDER-III
    accepts: every subprogram block starts at N00001, network numbers inside a
    block are consecutive, and the global project numbering is not used.
    """
    counter = 0
    result: list[str] = []
    for line in lines:
        match = re.match(r"^N\d{5,6}:\s?", line)
        if match:
            counter += 1
            line = f"N{counter:05d}: " + line[match.end():]
        result.append(line)
    return result


@dataclass
class EditPlan:
    plan_id: str
    request: str
    project_path: str
    baseline: str
    baseline_sha: str
    pmc_type: str
    reference: str
    design: dict[str, Any]
    merge_text: str
    symbols_csv: str
    diff_markdown: str
    affected_subprograms: list[int]
    new_subprograms: list[int]
    edit_classes: dict[str, int]
    checks: list[dict[str, Any]] = field(default_factory=list)
    summary: str = ""
    created_at: str = field(default_factory=_now)
    plan_hash: str = ""
    status: str = "proposed"

    @property
    def blocking(self) -> list[dict[str, Any]]:
        return [check for check in self.checks if check.get("level") == SEVERITY_ERROR]

    @property
    def appliable(self) -> bool:
        return not self.blocking

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": 1,
            "plan_id": self.plan_id,
            "request": self.request,
            "project_path": self.project_path,
            "baseline": self.baseline,
            "baseline_sha256": self.baseline_sha,
            "pmc_type": self.pmc_type,
            "reference": self.reference,
            "design": self.design,
            "affected_subprograms": self.affected_subprograms,
            "new_subprograms": self.new_subprograms,
            "edit_classes": self.edit_classes,
            "checks": self.checks,
            "summary": self.summary,
            "created_at": self.created_at,
            "plan_hash": self.plan_hash,
            "appliable": self.appliable,
            "status": self.status,
        }

    def save(self, directory: Path) -> dict[str, Any]:
        directory.mkdir(parents=True, exist_ok=True)
        # Write bytes: text mode would translate the explicit CRLF into CRCRLF,
        # and LADDER-III then ignores the ladder block of the merge file.
        merge_path = directory / "merge.mne"
        merge_path.write_bytes(self.merge_text.encode("cp1251", errors="replace"))
        symbols_path = directory / "symbols.csv"
        if self.symbols_csv:
            symbols_path.write_bytes(self.symbols_csv.encode("cp1251", errors="replace"))
        (directory / "diff.md").write_text(self.diff_markdown, encoding="utf-8")
        payload = self.to_dict()
        payload["merge_file"] = "merge.mne"
        payload["symbols_file"] = "symbols.csv" if self.symbols_csv else None
        payload["diff_file"] = "diff.md"
        (directory / "plan.json").write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        return payload


def _design_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _format_symbol_address(text: str) -> str:
    address = parse_address(text)
    if address is None:
        raise EngineError(INVALID_ARGS, f"{text!r} is not a PMC address")
    padded = f"{address.prefix}{address.number:04d}"
    return padded if address.bit is None else f"{padded}.{address.bit}"


def build_plan(
    program: Program,
    design: dict[str, Any],
    *,
    project_path: Path,
    baseline: Path,
    baseline_sha: str,
    pmc_type: str,
    reference_path: Path,
) -> EditPlan:
    if not isinstance(design, dict):
        raise EngineError(INVALID_ARGS, "`design` must be an object")
    request = str(design.get("request") or "").strip()
    if not request:
        raise EngineError(INVALID_ARGS, "`design.request` is required")

    checks: list[dict[str, Any]] = []
    affected: set[int] = set()
    new_programs: list[int] = []
    edit_classes: dict[str, int] = {"addition": 0, "modification": 0}

    section_start = next(sec["start_line"] for sec in program.sections if sec["key"] == "3")

    def body_slice(subprogram: Subprogram) -> list[str]:
        start = subprogram.line_start - (section_start + 1)
        end = subprogram.line_end - (section_start + 1) + 1
        return list(program.ladder_lines[start:end])

    blocks: list[list[str]] = []
    edits_by_subprogram: dict[int, list[tuple[int, list[str]]]] = {}
    diff_sections: list[str] = []

    def render_subprogram_block(number: int, name: str, comment: str, networks: list[Any]) -> list[str]:
        body: list[str] = [f"N00001: {'SUB':<11}{'71':<8}; SP"]
        body.append(f"{'':19}{'P' + str(number):<8}" + _comment_part(name, comment))
        for index, network in enumerate(networks, start=2):
            instructions = network.get("instructions") if isinstance(network, dict) else None
            if not isinstance(instructions, list):
                raise EngineError(INVALID_ARGS, "each network must have an `instructions` array")
            body.extend(render_network(index, instructions))
        body.append(f"N{len(networks) + 2:05d}: {'SUB':<11}{'72':<8}; SPE")
        return body

    # -- new subprogram -----------------------------------------------------
    add = design.get("add_subprogram")
    if add is not None:
        if not isinstance(add, dict):
            raise EngineError(INVALID_ARGS, "`add_subprogram` must be an object")
        number = add.get("number")
        if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= 9999:
            raise EngineError(INVALID_ARGS, "`add_subprogram.number` must be an integer 1..9999")
        existing = {sub.number for sub in program.subprograms}
        if number in existing:
            checks.append(
                {
                    "level": SEVERITY_ERROR,
                    "code": "subprogram_exists",
                    "message": f"P{number} already exists; use replace_subprogram to change it",
                }
            )
        name = str(add.get("name", "") or "")
        comment = str(add.get("comment", "") or "")
        networks = add.get("networks") or []
        if not isinstance(networks, list) or not networks:
            raise EngineError(INVALID_ARGS, "`add_subprogram.networks` must be a non-empty array")
        body = render_subprogram_block(number, name, comment, networks)
        blocks.append(body)
        affected.add(number)
        new_programs.append(number)
        edit_classes["addition"] += len(networks)
        diff_sections.append(
            f"### New subprogram P{number} {name}\n\n```\n" + "\n".join(body) + "\n```\n"
        )

    # -- replaced subprogram (full rewrite of one existing P number) --------
    replace = design.get("replace_subprogram")
    if replace is not None:
        if not isinstance(replace, dict):
            raise EngineError(INVALID_ARGS, "`replace_subprogram` must be an object")
        number = replace.get("number")
        if isinstance(number, bool) or not isinstance(number, int):
            raise EngineError(INVALID_ARGS, "`replace_subprogram.number` must be an integer")
        existing = next((sub for sub in program.subprograms if sub.number == number), None)
        if existing is None:
            checks.append(
                {
                    "level": SEVERITY_ERROR,
                    "code": "subprogram_missing",
                    "message": f"P{number} does not exist; use add_subprogram instead",
                }
            )
        name = str(replace.get("name") or (existing.name if existing else "") or "")
        comment = str(replace.get("comment") or (existing.comment if existing else "") or "")
        networks = replace.get("networks") or []
        if not isinstance(networks, list) or not networks:
            raise EngineError(INVALID_ARGS, "`replace_subprogram.networks` must be a non-empty array")
        body = render_subprogram_block(number, name, comment, networks)
        blocks.append(body)
        affected.add(number)
        edit_classes["modification"] += len(networks)
        diff_sections.append(
            f"### Replaced subprogram P{number} {name} ({len(networks)} networks)\n\n```\n"
            + "\n".join(body)
            + "\n```\n"
        )

    # -- appended networks --------------------------------------------------
    for index, item in enumerate(design.get("append_networks") or []):
        if not isinstance(item, dict):
            raise EngineError(INVALID_ARGS, "`append_networks` items must be objects")
        target = item.get("subprogram")
        if isinstance(target, bool) or not isinstance(target, int):
            raise EngineError(INVALID_ARGS, "`append_networks[].subprogram` must be an integer")
        subprogram = next((sub for sub in program.subprograms if sub.number == target), None)
        if subprogram is None:
            raise EngineError(INVALID_ARGS, f"subprogram P{target} not found")
        after = item.get("after_network")
        after_coil = str(item.get("after_coil", "") or "").strip()
        networks = item.get("networks") or []
        if not isinstance(networks, list) or not networks:
            raise EngineError(INVALID_ARGS, "`append_networks[].networks` must be non-empty")
        if after_coil:
            candidates = [network for network in subprogram.networks if network.coil_address == after_coil]
        else:
            candidates = [
                network
                for network in subprogram.networks
                if network.label.rstrip(":") == str(after).rstrip(":")
            ]
        if len(candidates) != 1:
            raise EngineError(
                INVALID_ARGS,
                f"append anchor matched {len(candidates)} network(s) in P{target}",
                hint="Use after_network (label) or after_coil with exactly one matching network.",
                details={"after_network": after, "after_coil": after_coil},
            )
        anchor_network = candidates[0]
        insert_after = _instruction_end(anchor_network.instructions[-1])
        last_label = max((network.number for network in subprogram.networks), default=0)
        rendered: list[str] = []
        for offset, network in enumerate(networks, start=1):
            instructions = network.get("instructions") if isinstance(network, dict) else None
            if not isinstance(instructions, list):
                raise EngineError(INVALID_ARGS, "each network must have an `instructions` array")
            rendered.extend(render_network(last_label + offset, instructions))
        position = insert_after - subprogram.line_start + 1
        edits_by_subprogram.setdefault(target, []).append((position, rendered))
        affected.add(target)
        edit_classes["addition"] += len(networks)
        diff_sections.append(
            f"### P{target}: new network after {anchor_network.label}\n\n```diff\n"
            + "\n".join(f"+{line}" for line in rendered)
            + "\n```\n"
        )

    # -- instruction insertions --------------------------------------------
    for item in design.get("insert_instructions") or []:
        if not isinstance(item, dict):
            raise EngineError(INVALID_ARGS, "`insert_instructions` items must be objects")
        match = item.get("after")
        instructions = item.get("instructions") or []
        if not isinstance(match, dict) or not isinstance(instructions, list) or not instructions:
            raise EngineError(INVALID_ARGS, "each insertion needs `after` and non-empty `instructions`")
        network = _select_network(program, item)
        owner = next(
            sub for sub in program.programs if any(candidate is network for candidate in sub.networks)
        )
        if owner.number is None or owner.number not in {sub.number for sub in program.subprograms}:
            raise EngineError(
                INVALID_ARGS,
                "insertions into MAIN are not supported; target a P-numbered subprogram",
            )
        anchor = _network_matches(network, match)
        insert_after = _instruction_end(anchor)
        rendered: list[str] = []
        for spec in instructions:
            rendered.extend(render_instruction(spec))
        subprogram = next(sub for sub in program.subprograms if sub.number == owner.number)
        position = insert_after - subprogram.line_start + 1
        edits_by_subprogram.setdefault(subprogram.number, []).append((position, rendered))
        affected.add(subprogram.number)
        edit_classes["modification"] += len(instructions)
        diff_sections.append(
            f"### P{subprogram.number}, network {network.label}: "
            f"insert after {anchor.mnemonic} {anchor.operand}\n\n```diff\n"
            + "\n".join(f"+{line}" for line in rendered)
            + "\n```\n"
        )

    # -- assemble modified subprograms (once per subprogram, edits merged) ---
    for number in sorted(edits_by_subprogram):
        subprogram = next(sub for sub in program.subprograms if sub.number == number)
        new_block = body_slice(subprogram)
        for position, rendered in sorted(edits_by_subprogram[number], key=lambda item: item[0], reverse=True):
            position = max(0, min(position, len(new_block)))
            new_block = new_block[:position] + rendered + new_block[position:]
        blocks.append(new_block)

    # -- symbols ------------------------------------------------------------
    symbols = design.get("symbols") or []
    symbol_rows: list[str] = []
    index = AddressIndex.build(program)
    for symbol in symbols:
        if not isinstance(symbol, dict):
            raise EngineError(INVALID_ARGS, "`symbols` items must be objects")
        address_text = str(symbol.get("address", "")).strip()
        formatted = _format_symbol_address(address_text)
        addresses = str(symbol.get("symbol", "") or "")
        comment = str(symbol.get("comment", "") or "")
        usages = index.of(address_text)
        parsed_address = parse_address(address_text)
        if parsed_address is not None and parsed_address.is_physical and not usages:
            checks.append(
                {
                    "level": SEVERITY_WARNING,
                    "code": "physical_availability_unconfirmed",
                    "message": (
                        f"{address_text} is a physical {parsed_address.prefix} point with no references in the "
                        "ladder; its module, base and point count must be confirmed in the PMC I/O configuration"
                    ),
                }
            )
        if usages and not symbol.get("allow_existing"):
            checks.append(
                {
                    "level": SEVERITY_WARNING,
                    "code": "address_already_used",
                    "message": f"{address_text} is already referenced {len(usages)} time(s) in the ladder",
                }
            )
        if formatted in program.symbols.entries or formatted.zfill(0) in program.symbols.entries:
            checks.append(
                {
                    "level": SEVERITY_WARNING,
                    "code": "symbol_exists",
                    "message": f"{formatted} already has a symbol-table entry; Import /ExtSym will update it",
                }
            )
        symbol_rows.append(f"{addresses},,BOOL,{formatted},{comment},,,")
    symbols_csv = ""
    if symbol_rows:
        symbols_csv = "\r\n".join(["%@2-E(SYM=1 SCP=2 TYP=3 ADR=4 CM1=5 CM2=6 CM3=7 CM4=8)", *symbol_rows]) + "\r\n"

    if not blocks:
        checks.append({"level": SEVERITY_ERROR, "code": "empty_design", "message": "the design changes nothing"})

    # Proven merge format: %@3 + program-separated subprogram blocks + %.
    # Header sections would make LADDER-III treat the file as a full project
    # and silently ignore the ladder subset.
    renumbered_blocks = [renumber_block(block) for block in blocks]
    merge_text = "\r\n".join(["%@3", *[line for block in renumbered_blocks for line in block], "%", ""])
    plan_hash = _design_hash(
        {
            "project": str(project_path),
            "baseline_sha256": baseline_sha,
            "pmc_type": pmc_type,
            "design": design,
        }
    )
    plan_id = "PLN-" + plan_hash[:12]
    diff_markdown = (
        f"# Change plan {plan_id}\n\nRequest: {request}\n\n"
        + "\n".join(diff_sections)
        + "\n## Checks\n\n"
        + ("\n".join(f"- [{check['level']}] {check['code']}: {check['message']}" for check in checks) or "- none")
        + "\n"
    )
    summary = (
        f"{len(affected)} subprogram(s) affected, {len(new_programs)} new, "
        f"{edit_classes['addition']} addition(s), {edit_classes['modification']} insertion(s)"
    )
    return EditPlan(
        plan_id=plan_id,
        request=request,
        project_path=str(project_path),
        baseline=str(baseline),
        baseline_sha=baseline_sha,
        pmc_type=pmc_type,
        reference=str(reference_path),
        design=design,
        merge_text=merge_text,
        symbols_csv=symbols_csv,
        diff_markdown=diff_markdown,
        affected_subprograms=sorted(affected),
        new_subprograms=sorted(new_programs),
        edit_classes=edit_classes,
        checks=checks,
        summary=summary,
        plan_hash=plan_hash,
    )
