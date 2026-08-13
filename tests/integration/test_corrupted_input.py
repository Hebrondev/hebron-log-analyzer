from pathlib import Path
from unittest.mock import patch

from hebron_log_analyzer.analysis.engine import AnalysisEngine
from hebron_log_analyzer.models import AnalysisOptions


def test_partially_corrupted_file_keeps_valid_lines(tmp_path: Path) -> None:
    content = (
        '{"level": "info", "message": "good line one"}\n'
        "\x00\x01 binary garbage \xff\n"
        '{"level": "error", "message": "good line two"}\n'
    )
    path = tmp_path / "mixed.jsonl"
    path.write_bytes(content.encode("utf-8", errors="surrogateescape"))

    engine = AnalysisEngine()
    summary = engine.analyze([path], AnalysisOptions())

    assert summary.total_lines == 3
    assert summary.parsed_lines + summary.unparsed_lines == 3


def test_cancellation_returns_partial_summary(tmp_path: Path) -> None:
    lines = "\n".join(f"2024-01-01 10:00:{i:02d} [App] INFO event {i}" for i in range(50))
    path = tmp_path / "big.log"
    path.write_text(lines + "\n", encoding="utf-8")

    engine = AnalysisEngine()

    def _interrupting_callback(*_args: object) -> None:
        raise KeyboardInterrupt

    summary = engine.analyze([path], AnalysisOptions(), progress_callback=_interrupting_callback)

    assert summary.warnings
    assert "cancelled" in summary.warnings[0].lower()
    assert summary.files_processed == 0


def test_nonexistent_file_recorded_as_warning_not_crash(tmp_path: Path) -> None:
    missing = tmp_path / "missing.log"
    existing = tmp_path / "exists.log"
    existing.write_text("2024-01-01 10:00:00 INFO ok\n", encoding="utf-8")

    engine = AnalysisEngine()
    with patch("hebron_log_analyzer.analysis.engine.build_reader_for_path") as mock_build:
        from hebron_log_analyzer.readers import build_reader_for_path

        def side_effect(path: Path, *, encoding: str = "utf-8"):  # type: ignore[no-untyped-def]
            if path == missing:
                from hebron_log_analyzer.exceptions import FileAccessError

                raise FileAccessError(f"The input path does not exist: {path}")
            return build_reader_for_path(path, encoding=encoding)

        mock_build.side_effect = side_effect
        summary = engine.analyze([missing, existing], AnalysisOptions())

    assert summary.files_processed == 1
    assert len(summary.warnings) == 1
