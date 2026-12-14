# @local/fanuc-pmc-engineer

DSH bundle for FANUC PMC ENGINEER. This package is a thin bridge: every tool
call spawns the local Python engine (`../engine`, `fanuc_engine`) and returns its
structured JSON result. The model never edits FANUC project files with raw text
operations.

Install the bundle from this folder through the DSH plugin manager; see the
repository `INSTALL.md`. The bundle expects the `engine` directory next to
`package` (the default layout of this repository).
