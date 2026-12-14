"""Engine configuration.

The DSH bundle passes overrides through environment variables
(``FANUC_ENGINE_HOME``, ``FANUC_LADDER3_EXE``, ``FANUC_ENGINE_LLM_MODE`` ...).
Everything else lives in ``%LOCALAPPDATA%\\fanuc-pmc-engineer\\config.json`` so a
second session, a subagent, or a human running the CLI sees the same settings.

Precedence: environment > config file > built-in defaults.
"""

from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any

from .fsutil import atomic_write_json, read_json

SCHEMA_VERSION = 1

DEFAULT_CONFIG: dict[str, Any] = {
    "schema": SCHEMA_VERSION,
    "ladder3": {
        "exe": None,
        "cwd": None,
        "timeout_s": 300,
        "work_dir": None,
        "keep_temp": False,
        "pmc_type": None,
    },
    "safety": {
        "require_human_approval": True,
        "allow_compile": True,
        "allow_export_memdata": False,
        "allow_write_under_station_backup": False,
    },
    "modes": {
        "default": "ANALYSIS",
        "allowed": ["ANALYSIS", "ADD_FUNCTION", "APPROVED_MODIFICATION"],
    },
    "llm": {
        "enabled": False,
        "mode": "off",
        "base_url": "",
        "model": "",
        "api_key_env": "FANUC_LLM_API_KEY",
        "temperature": 0.1,
        "max_fragment_chars": 20000,
    },
    "analysis": {
        "max_lines_scanned": 400000,
        "address_sample_limit": 200,
    },
}

DEFAULT_HOME = Path(
    os.environ.get("LOCALAPPDATA")
    or os.environ.get("XDG_DATA_HOME")
    or str(Path.home() / ".local" / "share")
) / "fanuc-pmc-engineer"


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


class Config:
    """Loaded configuration plus the resolved engine home directory."""

    def __init__(self, home: Path, data: dict[str, Any]) -> None:
        self.home = home
        self.data = data
        self.path = home / "config.json"

    # -- construction -------------------------------------------------------
    @classmethod
    def load(cls, home: str | Path | None = None) -> "Config":
        env_home = os.environ.get("FANUC_ENGINE_HOME")
        resolved_home = Path(home or env_home or DEFAULT_HOME).expanduser()
        resolved_home.mkdir(parents=True, exist_ok=True)
        config_path = resolved_home / "config.json"
        stored = read_json(config_path, default={}) or {}
        data = _deep_merge(DEFAULT_CONFIG, stored if isinstance(stored, dict) else {})
        data["schema"] = SCHEMA_VERSION

        env_exe = os.environ.get("FANUC_LADDER3_EXE")
        if env_exe:
            data["ladder3"]["exe"] = env_exe
        env_llm_mode = os.environ.get("FANUC_ENGINE_LLM_MODE")
        if env_llm_mode:
            data["llm"]["mode"] = env_llm_mode
            data["llm"]["enabled"] = env_llm_mode != "off"

        instance = cls(resolved_home, data)
        if not config_path.exists():
            instance.save()
        return instance

    # -- persistence --------------------------------------------------------
    def save(self) -> None:
        atomic_write_json(self.path, self.data)

    # -- access -------------------------------------------------------------
    def get(self, dotted: str, default: Any = None) -> Any:
        node: Any = self.data
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def set(self, dotted: str, value: Any, *, persist: bool = True) -> None:
        parts = dotted.split(".")
        node = self.data
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = value
        if persist:
            self.save()

    # -- derived paths ------------------------------------------------------
    @property
    def logs_dir(self) -> Path:
        return self.home / "logs"

    @property
    def projects_dir(self) -> Path:
        return self.home / "projects"

    @property
    def runs_dir(self) -> Path:
        return self.home / "runs"

    @property
    def work_dir(self) -> Path:
        configured = self.get("ladder3.work_dir")
        return Path(configured).expanduser() if configured else self.runs_dir

    def ladder3_exe(self) -> Path | None:
        configured = self.get("ladder3.exe")
        if configured:
            return Path(configured)
        return None
