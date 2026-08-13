import gzip
from pathlib import Path
from unittest.mock import patch

import pytest

from hebron_log_analyzer.exceptions import FileAccessError
from hebron_log_analyzer.readers import build_reader_for_path
from hebron_log_analyzer.readers.gzip_reader import GzipLogReader
from hebron_log_analyzer.readers.text_reader import TextLogReader


def test_build_reader_for_path_picks_gzip_for_gz_suffix(tmp_path: Path) -> None:
    path = tmp_path / "app.log.gz"
    assert isinstance(build_reader_for_path(path), GzipLogReader)


def test_build_reader_for_path_picks_text_for_plain_files(tmp_path: Path) -> None:
    path = tmp_path / "app.log"
    assert isinstance(build_reader_for_path(path), TextLogReader)


def test_text_reader_reads_lines(tmp_path: Path) -> None:
    path = tmp_path / "app.log"
    path.write_text("first\nsecond\n", encoding="utf-8")
    reader = TextLogReader(path)
    assert list(reader.read_lines()) == ["first", "second"]


def test_text_reader_missing_file_raises_file_access_error(tmp_path: Path) -> None:
    reader = TextLogReader(tmp_path / "missing.log")
    with pytest.raises(FileAccessError, match="does not exist"):
        list(reader.read_lines())


def test_text_reader_permission_error_raises_file_access_error(tmp_path: Path) -> None:
    path = tmp_path / "app.log"
    path.write_text("line\n", encoding="utf-8")
    reader = TextLogReader(path)
    with (
        patch.object(Path, "open", side_effect=PermissionError),
        pytest.raises(FileAccessError, match="permissions"),
    ):
        list(reader.read_lines())


def test_gzip_reader_reads_lines(tmp_path: Path) -> None:
    path = tmp_path / "app.log.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        handle.write("first\nsecond\n")
    reader = GzipLogReader(path)
    assert list(reader.read_lines()) == ["first", "second"]


def test_gzip_reader_rejects_invalid_gzip(tmp_path: Path) -> None:
    path = tmp_path / "broken.log.gz"
    path.write_bytes(b"not gzip data")
    reader = GzipLogReader(path)
    with pytest.raises(FileAccessError, match="not a valid gzip"):
        list(reader.read_lines())


def test_gzip_reader_missing_file_raises_file_access_error(tmp_path: Path) -> None:
    reader = GzipLogReader(tmp_path / "missing.log.gz")
    with pytest.raises(FileAccessError, match="does not exist"):
        list(reader.read_lines())
