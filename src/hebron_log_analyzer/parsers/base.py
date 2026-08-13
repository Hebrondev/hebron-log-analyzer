"""Abstract base class implemented by every log format parser."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence

from hebron_log_analyzer.models import LogEntry, LogFormat


class BaseLogParser(ABC):
    """Interprets raw log lines of one specific format into :class:`LogEntry` records.

    Concrete parsers must be stateless with respect to line content (each
    call to :meth:`parse_line` is independent) so they can be reused freely
    across files without leaking state between them.
    """

    format_id: LogFormat
    display_name: str

    def detect_confidence(self, sample_lines: Sequence[str]) -> float:
        """Return a confidence score in ``[0.0, 1.0]`` that this parser fits ``sample_lines``.

        A confidence of ``0.0`` means the parser almost certainly cannot
        interpret the sample; ``1.0`` means it is unambiguously the right
        format. The registry picks the highest-scoring parser above its
        detection threshold, falling back to the generic parser otherwise.
        """
        if not sample_lines:
            return 0.0
        matches = sum(1 for line in sample_lines if line.strip() and self._looks_like_match(line))
        non_empty = sum(1 for line in sample_lines if line.strip())
        if non_empty == 0:
            return 0.0
        return matches / non_empty

    @abstractmethod
    def _looks_like_match(self, line: str) -> bool:
        """Cheap, single-line heuristic used by the default :meth:`detect_confidence`."""
        raise NotImplementedError

    @abstractmethod
    def parse_line(self, raw_line: str, *, file_name: str, line_number: int) -> LogEntry:
        """Parse a single raw line into a :class:`LogEntry`.

        Implementations must always return a ``LogEntry`` rather than
        raising for unparsable content: set ``parsed_successfully=False``
        so the line is counted and preserved rather than dropped.
        """
        raise NotImplementedError
