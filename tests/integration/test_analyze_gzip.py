import gzip
from pathlib import Path

from hebron_log_analyzer.analysis.engine import AnalysisEngine
from hebron_log_analyzer.models import AnalysisOptions


def test_analyze_gzip_compressed_file(tmp_path: Path) -> None:
    content = (
        "2024-01-01 10:00:00 [App] INFO first event\n"
        "2024-01-01 10:00:01 [App] WARNING second event\n"
    )
    gz_path = tmp_path / "app.log.gz"
    with gzip.open(gz_path, "wt", encoding="utf-8") as handle:
        handle.write(content)

    engine = AnalysisEngine()
    summary = engine.analyze([gz_path], AnalysisOptions())

    assert summary.files_processed == 1
    assert summary.total_lines == 2
    assert summary.parsed_lines == 2


def test_analyze_reports_bad_gzip_as_warning(tmp_path: Path) -> None:
    fake_gz = tmp_path / "broken.log.gz"
    fake_gz.write_bytes(b"this is not a real gzip file")

    engine = AnalysisEngine()
    summary = engine.analyze([fake_gz], AnalysisOptions())

    assert summary.files_processed == 0
    assert len(summary.warnings) == 1
    assert "broken.log.gz" in summary.warnings[0]
