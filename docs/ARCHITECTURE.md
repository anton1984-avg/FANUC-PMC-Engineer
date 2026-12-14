# Architecture

```
DSH plugin (package/index.js)
        │  one JSON call per tool, stdin/stdout
        ▼
fanuc_engine (Python, standard library)
  ├─ fanuc/            LADDER-III batch runner, image facts, PMC types
  ├─ ladder_parser/    mnemonic → IR (sections, networks, instructions)
  ├─ ladder_ir/        Program/Subprogram/Network/Instruction, symbols, I/O
  ├─ address_analyzer/ usage index, free-resource evidence classes
  ├─ dependency_graph/ network-level read → write graph
  ├─ m_code_analyzer/  DECB ranges, FIN, conflicts, free M codes
  ├─ preflight/        blocking checklist before a plan
  ├─ project_editor/   plans, diff, transactional working copy
  └─ compiler/         static validation, post-build verification
```

## Design rules

- The station `.000` image is the baseline; the station backup folder is never
  written.
- `.LAD` is never parsed or patched directly; only LADDER-III batch mode touches
  it.
- Mnemonic text is the editable representation; a partial `%@3` merge is used
  because a full-file merge can fail Compile on production projects.
- Every change is a plan with a diff and checks; applying it requires an
  out-of-band approval token, then compiles, exports, decompiles and compares.
- "Free" address is an evidence class, not a guess: `physically_free`,
  `logically_unused`, `reserved`, `unconfirmed`.
- Password reading requires a verified field layout and a calibrated 56-vector
  basis; without them the tool reports the slot as unreadable.

## Tool flow for a change

1. `preflight_change` — design-level checks.
2. `propose_change` — render partial merge + symbol CSV, build plan.
3. Engineer runs `python -m fanuc_engine.cli approve --plan <plan.json>`.
4. `fanuc_set_mode` — writing mode with a reason.
5. `apply_change` — backup, merge, compile, export, decompile, compare,
   rollback on mismatch.

## Tests

Tests use synthetic mnemonics and images. Real station exports are not part of
the repository; optional integration tests can be supplied locally via an
explicit path/environment and are skipped otherwise.
