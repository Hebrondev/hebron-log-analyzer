"""Streaming reader for plain-text log files."""

from __future__ import annotations

from collections.abc import Iterator

from hebron_log_analyzer.exceptions import FileAccessError
from hebron_log_analyzer.readers.base import BaseLogReader


class TextLogReader(BaseLogReader):
    """Reads a plain-text file line by line using a bounded memory footprint."""

    def read_lines(self) -> Iterator[str]:
        try:
            with self.path.open(
                "r", encoding=self.encoding, errors="replace", newline=""
            ) as handle:
                for raw_line in handle:
                    yield raw_line.rstrip("\r\n")
        except PermissionError as exc:
            raise FileAccessError(
                "The file could not be read due to insufficient permissions."
            ) from exc
        except FileNotFoundError as exc:
            raise FileAccessError(f"The input path does not exist: {self.path}") from exc
        except OSError as exc:
            raise FileAccessError(f"The file could not be read: {self.path}") from exc
