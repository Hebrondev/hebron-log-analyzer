"""Domain-specific exceptions for Hebron Log Analyzer.

All exceptions raised by the library's internal components should derive
from :class:`HebronLogAnalyzerError` so that the CLI layer can catch a
single base class and translate failures into user-friendly messages.
"""

from __future__ import annotations

from collections.abc import Mapping


class HebronLogAnalyzerError(Exception):
    """Base class for all domain errors raised by this package."""

    def __init__(
        self,
        message: str = "",
        *,
        localization_key: str | None = None,
        localization_context: Mapping[str, object] | None = None,
    ) -> None:
        super().__init__(message)
        self.localization_key = localization_key
        self.localization_context = dict(localization_context or {})


class UnsupportedFormatError(HebronLogAnalyzerError):
    """Raised when no parser can interpret a log file or an explicit format is invalid."""


class FileAccessError(HebronLogAnalyzerError):
    """Raised when a file or directory cannot be read due to I/O or permission issues."""


class InvalidConfigurationError(HebronLogAnalyzerError):
    """Raised when CLI options or runtime configuration are inconsistent or invalid."""


class ReportGenerationError(HebronLogAnalyzerError):
    """Raised when a report cannot be rendered or written to disk."""


class ParsingError(HebronLogAnalyzerError):
    """Raised when a parser encounters an unrecoverable error while reading a line."""


class AnalysisCancelledError(HebronLogAnalyzerError):
    """Raised when the user cancels an in-progress analysis (e.g. via Ctrl+C)."""
