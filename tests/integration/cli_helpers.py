"""Shared helpers for CLI integration tests."""

from typer.testing import Result

try:
    from click import unstyle
except ImportError:  # Typer 0.27+ vendors Click instead of installing it separately.
    from typer._click._compat import strip_ansi as unstyle


def unstyled_output(result: Result) -> str:
    """Return the combined user-visible CLI output without ANSI styling."""
    return unstyle(result.output)
