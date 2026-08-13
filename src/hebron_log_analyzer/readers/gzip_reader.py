"""Streaming reader for gzip-compressed log files.

Files are decompressed on the fly using :mod:`gzip`'s streaming API; the
compressed file is never fully materialized in memory or written back to
disk in decompressed form.
"""

from __future__ import annotations

import gzip
from collections.abc import Iterator

from hebron_log_analyzer.exceptions import FileAccessError
from hebron_log_analyzer.readers.base import BaseLogReader


class GzipLogReader(BaseLogReader):
    """Reads a ``.gz`` compressed text file line by line without full decompression."""

    def read_lines(self) -> Iterator[str]:
        try:
            with gzip.open(
                self.path, mode="rt", encoding=self.encoding, errors="replace", newline=""
            ) as handle:
                for raw_line in handle:
                    yield raw_line.rstrip("\r\n")
        except PermissionError as exc:
            raise FileAccessError(
                "The file could not be read due to insufficient permissions."
            ) from exc
        except FileNotFoundError as exc:
            raise FileAccessError(f"The input path does not exist: {self.path}") from exc
        except gzip.BadGzipFile as exc:
            raise FileAccessError(f"The file is not a valid gzip archive: {self.path}") from exc
        except OSError as exc:
            raise FileAccessError(f"The file could not be read: {self.path}") from exc
