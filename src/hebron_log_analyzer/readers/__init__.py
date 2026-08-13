"""Streaming file readers used to feed raw lines into parsers."""

from __future__ import annotations

from pathlib import Path

from hebron_log_analyzer.readers.base import BaseLogReader
from hebron_log_analyzer.readers.gzip_reader import GzipLogReader
from hebron_log_analyzer.readers.text_reader import TextLogReader

__all__ = ["BaseLogReader", "GzipLogReader", "TextLogReader", "build_reader_for_path"]


def build_reader_for_path(path: Path, *, encoding: str = "utf-8") -> BaseLogReader:
    """Return the appropriate reader implementation based on the file extension."""
    if path.suffix.lower() == ".gz":
        return GzipLogReader(path, encoding=encoding)
    return TextLogReader(path, encoding=encoding)
