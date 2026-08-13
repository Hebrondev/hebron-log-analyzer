"""Abstract base class for line-oriented log readers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator
from pathlib import Path


class BaseLogReader(ABC):
    """Reads a single file and yields raw text lines without loading it fully into memory."""

    def __init__(self, path: Path, *, encoding: str = "utf-8") -> None:
        self.path = path
        self.encoding = encoding

    @abstractmethod
    def read_lines(self) -> Iterator[str]:
        """Yield successive lines from the underlying file, stripped of the newline."""
        raise NotImplementedError

    def file_size_bytes(self) -> int:
        """Return the on-disk size of the file in bytes, used for progress reporting."""
        return self.path.stat().st_size
