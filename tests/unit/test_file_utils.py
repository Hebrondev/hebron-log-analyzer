from pathlib import Path
from unittest.mock import patch

import pytest

from hebron_log_analyzer.exceptions import FileAccessError
from hebron_log_analyzer.utils.file_utils import discover_log_files, resolve_output_directory


def test_discover_log_files_raises_for_missing_root(tmp_path: Path) -> None:
    with pytest.raises(FileAccessError, match="does not exist"):
        discover_log_files(tmp_path / "missing")


def test_discover_log_files_filters_by_extension(tmp_path: Path) -> None:
    (tmp_path / "a.log").write_text("x", encoding="utf-8")
    (tmp_path / "readme.md").write_text("x", encoding="utf-8")
    files = discover_log_files(tmp_path)
    assert {f.name for f in files} == {"a.log"}


def test_discover_log_files_respects_exclude_pattern(tmp_path: Path) -> None:
    (tmp_path / "a.log").write_text("x", encoding="utf-8")
    (tmp_path / "b.log").write_text("x", encoding="utf-8")
    files = discover_log_files(tmp_path, exclude_patterns=("b.*",))
    assert {f.name for f in files} == {"a.log"}


def test_resolve_output_directory_creates_directory(tmp_path: Path) -> None:
    target = tmp_path / "reports"
    resolved = resolve_output_directory(target)
    assert resolved.exists()
    assert resolved.is_dir()


def test_resolve_output_directory_raises_on_os_error(tmp_path: Path) -> None:
    with (
        patch.object(Path, "mkdir", side_effect=OSError("disk full")),
        pytest.raises(FileAccessError, match="could not be written"),
    ):
        resolve_output_directory(tmp_path / "reports")
