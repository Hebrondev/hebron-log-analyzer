"""Filesystem discovery helpers built on :mod:`pathlib`.

All path handling goes through this module so that directory traversal,
inclusion/exclusion filtering and output-path resolution stay consistent
and are exercised by a single set of tests.
"""

from __future__ import annotations

import fnmatch
from pathlib import Path

from hebron_log_analyzer.exceptions import FileAccessError

SUPPORTED_SUFFIXES = frozenset({".log", ".txt", ".json", ".jsonl", ".gz"})


def discover_log_files(
    root: Path,
    *,
    recursive: bool = False,
    include_patterns: tuple[str, ...] = (),
    exclude_patterns: tuple[str, ...] = (),
) -> list[Path]:
    """Return the list of candidate log files under ``root``.

    If ``root`` is a single file, it is returned as-is (subject to the
    include/exclude filters). If it is a directory, files are discovered
    non-recursively unless ``recursive`` is set.
    """
    if not root.exists():
        raise FileAccessError(f"The input path does not exist: {root}")

    if root.is_file():
        candidates = [root]
    else:
        pattern = "**/*" if recursive else "*"
        candidates = [path for path in root.glob(pattern) if path.is_file()]

    filtered = [
        path for path in candidates if _matches_filters(path, include_patterns, exclude_patterns)
    ]
    return sorted(filtered)


def _matches_filters(
    path: Path,
    include_patterns: tuple[str, ...],
    exclude_patterns: tuple[str, ...],
) -> bool:
    name = path.name
    if exclude_patterns and any(fnmatch.fnmatch(name, pattern) for pattern in exclude_patterns):
        return False
    if include_patterns:
        return any(fnmatch.fnmatch(name, pattern) for pattern in include_patterns)
    return path.suffix.lower() in SUPPORTED_SUFFIXES or name.endswith(".log.gz")


def resolve_output_directory(output_dir: Path) -> Path:
    """Ensure ``output_dir`` exists and return its resolved, absolute path.

    Raises :class:`FileAccessError` if the directory cannot be created
    (e.g. due to insufficient permissions or a path traversal attempt
    resolving outside of any writable location).
    """
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise FileAccessError(
            f"The report could not be written to the selected output directory: {output_dir}"
        ) from exc
    return output_dir.resolve()
