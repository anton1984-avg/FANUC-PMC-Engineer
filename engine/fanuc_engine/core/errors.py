"""Structured engine errors.

Every tool failure is a machine-readable ``code`` plus a message aimed at the
engineer (and at the model that has to decide what to ask the user next). The
code list is the contract used by the DSH bridge and by the tests.
"""

from __future__ import annotations

from typing import Any

# --- Stable error codes -----------------------------------------------------
INVALID_ARGS = "INVALID_ARGS"
PROJECT_NOT_FOUND = "PROJECT_NOT_FOUND"
PROJECT_CHANGED = "PROJECT_CHANGED"
UNSUPPORTED_FORMAT = "UNSUPPORTED_FORMAT"
NOT_ANALYZED = "NOT_ANALYZED"
NOT_IMPLEMENTED = "NOT_IMPLEMENTED"
NEED_USER_INPUT = "NEED_USER_INPUT"
MODE_FORBIDDEN = "MODE_FORBIDDEN"
CONFIRMATION_REQUIRED = "CONFIRMATION_REQUIRED"
PROJECT_LOCKED = "PROJECT_LOCKED"
UNSAFE_PATH = "UNSAFE_PATH"
LADDER3_NOT_FOUND = "LADDER3_NOT_FOUND"
LADDER3_FAILED = "LADDER3_FAILED"
COMPILE_FAILED = "COMPILE_FAILED"
VALIDATION_FAILED = "VALIDATION_FAILED"
INTERNAL = "INTERNAL"


class EngineError(Exception):
    """A failure that is safe to render to the model and to the engineer.

    ``exit_code`` stays 0 for expected engineering failures: the DSH bridge
    distinguishes success from failure by the ``ok`` field, not by the process
    exit status. Only a broken engine process exits non-zero.
    """

    def __init__(
        self,
        code: str,
        message: str,
        *,
        hint: str | None = None,
        details: dict[str, Any] | None = None,
        exit_code: int = 0,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint
        self.details = details or {}
        self.exit_code = exit_code

    def to_dict(self, tool: str | None = None) -> dict[str, Any]:
        error: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.hint:
            error["hint"] = self.hint
        if self.details:
            error["details"] = self.details
        payload: dict[str, Any] = {"ok": False, "error": error}
        if tool:
            payload["tool"] = tool
        return payload
