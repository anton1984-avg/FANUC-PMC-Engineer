"""FANUC PMC ENGINEER - local engineering core for FANUC PMC / LADDER-III.

The package is deliberately dependency-free (Python standard library only) so it
can run on an industrial PC next to FANUC LADDER-III without a package manager
or network access.

The engine never edits a FANUC project as raw text: every mutation goes through
``project_editor`` (transactional patch application on a working copy) and every
read-only fact is derived by ``fanuc``/``ladder_parser`` modules.
"""

from __future__ import annotations

ENGINE_NAME = "fanuc-pmc-engineer"
__version__ = "0.3.2"
