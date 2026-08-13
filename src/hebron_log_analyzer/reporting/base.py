"""Shared contract for reporters that write one or more files to disk."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from hebron_log_analyzer.models import AnalysisSummary

SCHEMA_VERSION = "1.0.0"


class BaseReporter(ABC):
    """A reporter that renders an :class:`AnalysisSummary` into one or more output files."""

    format_name: str

    @abstractmethod
    def generate(self, summary: AnalysisSummary, output_dir: Path) -> tuple[Path, ...]:
        """Write the report for ``summary`` into ``output_dir`` and return the written paths."""
        raise NotImplementedError
