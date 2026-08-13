from pathlib import Path

from hebron_log_analyzer.analysis.engine import AnalysisEngine
from hebron_log_analyzer.models import AnalysisOptions
from hebron_log_analyzer.utils.file_utils import discover_log_files


def test_discover_log_files_non_recursive(tmp_path: Path) -> None:
    (tmp_path / "a.log").write_text("line one\n", encoding="utf-8")
    (tmp_path / "b.log").write_text("line two\n", encoding="utf-8")
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "c.log").write_text("line three\n", encoding="utf-8")

    files = discover_log_files(tmp_path, recursive=False)
    assert {f.name for f in files} == {"a.log", "b.log"}


def test_discover_log_files_recursive(tmp_path: Path) -> None:
    (tmp_path / "a.log").write_text("line one\n", encoding="utf-8")
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "c.log").write_text("line three\n", encoding="utf-8")

    files = discover_log_files(tmp_path, recursive=True)
    assert {f.name for f in files} == {"a.log", "c.log"}


def test_analyze_multiple_files_in_directory(tmp_path: Path) -> None:
    (tmp_path / "a.log").write_text(
        "2024-01-01 10:00:00 [App] INFO first event\n", encoding="utf-8"
    )
    (tmp_path / "b.log").write_text(
        "2024-01-01 10:00:01 [App] INFO second event\n", encoding="utf-8"
    )

    files = discover_log_files(tmp_path, recursive=False)
    engine = AnalysisEngine()
    summary = engine.analyze(files, AnalysisOptions())

    assert summary.files_processed == 2
    assert summary.total_lines == 2
    assert dict(summary.file_counts) == {"a.log": 1, "b.log": 1}
