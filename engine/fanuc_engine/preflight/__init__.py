"""Preflight checks: prove that a proposed change can work before it is built.

Every rule here comes from a real failure on the reference machine. The checks
return ``error`` findings that block a plan, and ``warning``/``info`` findings
that require explicit engineering review.
"""

from .checks import run_preflight  # noqa: F401
