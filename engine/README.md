# fanuc_engine

Python engine behind the DSH plugin `@local/fanuc-pmc-engineer`. Standard
library only (Python 3.10+); it can also be used directly:

```powershell
$env:PYTHONPATH = (Get-Location).Path
python -m fanuc_engine.cli health
python -m fanuc_engine.cli catalog --out ..\package\tools.json
'{"args":{"path":"C:\\project\\PMC1.mne"}}' | python -m fanuc_engine.cli call --tool project_info
```

Layout: `core/` config/state/logging, `fanuc/` LADDER-III batch and image facts,
`ladder_parser/` mnemonic→IR, `ladder_ir/` model, `address_analyzer/`,
`dependency_graph/`, `m_code_analyzer/`, `preflight/`, `project_editor/`,
`password/`, `compiler/`, `reports/`, `mcp/`, `tools/`.

Run the tests with `python -m unittest discover -s tests -t .`.
