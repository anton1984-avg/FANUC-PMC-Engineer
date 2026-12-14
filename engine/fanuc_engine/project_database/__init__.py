"""Per-machine technical profiles (implementation: :mod:`fanuc_engine.core.state`).

The database is intentionally file-based: one JSON profile and one journal per
project path, keyed by a stable directory name, so two machines can never
accidentally share a profile. This module is the public facade.
"""

from ..core.state import (  # noqa: F401
    READ_MODES,
    WRITE_MODES,
    ProjectStore,
    classify_path,
    profile_facts,
    project_key,
    resolve_path,
)
