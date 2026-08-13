"""Registry responsible for automatic log format detection and parser lookup."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from hebron_log_analyzer.exceptions import UnsupportedFormatError
from hebron_log_analyzer.models import LogFormat
from hebron_log_analyzer.parsers.base import BaseLogParser
from hebron_log_analyzer.parsers.generic_parser import GenericTextParser
from hebron_log_analyzer.parsers.json_parser import JsonLogParser
from hebron_log_analyzer.parsers.syslog_parser import SyslogParser
from hebron_log_analyzer.parsers.web_access_parser import WebAccessParser

DETECTION_CONFIDENCE_THRESHOLD = 0.6


@dataclass(frozen=True, slots=True)
class DetectionResult:
    """The outcome of running automatic format detection over a sample of lines."""

    parser: BaseLogParser
    confidence: float


class ParserRegistry:
    """Holds all known parsers and selects the best match for a given input."""

    def __init__(self) -> None:
        self._specific_parsers: list[BaseLogParser] = [
            JsonLogParser(),
            WebAccessParser(),
            SyslogParser(),
        ]
        self._generic_parser: BaseLogParser = GenericTextParser()
        self._by_format: dict[LogFormat, BaseLogParser] = {
            parser.format_id: parser for parser in self._specific_parsers
        }
        self._by_format[self._generic_parser.format_id] = self._generic_parser

    @property
    def available_formats(self) -> tuple[LogFormat, ...]:
        """Return every format identifier known to this registry, generic included."""
        return tuple(self._by_format.keys())

    def get_parser(self, format_id: LogFormat) -> BaseLogParser:
        """Return the parser explicitly registered for ``format_id``."""
        try:
            return self._by_format[format_id]
        except KeyError as exc:
            raise UnsupportedFormatError(f"Unsupported log format requested: {format_id}") from exc

    def detect(self, sample_lines: Sequence[str]) -> DetectionResult:
        """Pick the best-fitting parser for ``sample_lines``, falling back to generic text."""
        best_parser: BaseLogParser | None = None
        best_confidence = 0.0
        for parser in self._specific_parsers:
            confidence = parser.detect_confidence(sample_lines)
            if confidence > best_confidence:
                best_confidence = confidence
                best_parser = parser

        if best_parser is not None and best_confidence >= DETECTION_CONFIDENCE_THRESHOLD:
            return DetectionResult(parser=best_parser, confidence=best_confidence)

        return DetectionResult(parser=self._generic_parser, confidence=1.0)
