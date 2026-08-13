"""Helpers for safely handling untrusted text extracted from log files.

Log files are treated as untrusted input throughout this project. These
helpers centralize the defensive measures applied before untrusted text is
displayed, stored as a sample, or embedded into a report.
"""

from __future__ import annotations

import html
import re

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]|\x1b\][^\x07]*\x07|\x1b[@-_]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def strip_ansi_sequences(text: str) -> str:
    """Remove ANSI escape sequences (color codes, cursor movement, OSC) from ``text``.

    Untrusted log lines must never be allowed to manipulate the user's
    terminal, so this is applied before any console output.
    """
    without_ansi = _ANSI_ESCAPE_RE.sub("", text)
    return _CONTROL_CHARS_RE.sub("", without_ansi)


def truncate_line(text: str, max_length: int) -> str:
    """Truncate ``text`` to ``max_length`` characters, appending a marker if cut."""
    if len(text) <= max_length:
        return text
    return text[:max_length] + " …[truncated]"


def sanitize_for_display(text: str, max_length: int) -> str:
    """Apply the full sanitization pipeline used before showing untrusted text."""
    return truncate_line(strip_ansi_sequences(text), max_length)


def escape_html(text: str) -> str:
    """Escape ``text`` for safe embedding in HTML output."""
    return html.escape(text, quote=True)
