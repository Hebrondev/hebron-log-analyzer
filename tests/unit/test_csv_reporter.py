import csv
from pathlib import Path

from hebron_log_analyzer.models import AnalysisSummary
from hebron_log_analyzer.reporting.csv_reporter import CsvReporter

_EXPECTED_FILE_NAMES = {
    "summary.csv",
    "severity_distribution.csv",
    "event_signatures.csv",
    "ip_statistics.csv",
    "heuristic_findings.csv",
    "http_statistics.csv",
}


def test_generate_writes_all_expected_files(
    tmp_path: Path, sample_summary: AnalysisSummary
) -> None:
    reporter = CsvReporter()
    paths = reporter.generate(sample_summary, tmp_path)
    names = {path.name for path in paths}
    assert names == _EXPECTED_FILE_NAMES
    for path in paths:
        assert path.exists()


def test_event_signatures_csv_uses_spanish_headers_by_default(
    tmp_path: Path, sample_summary: AnalysisSummary
) -> None:
    reporter = CsvReporter()
    reporter.generate(sample_summary, tmp_path)
    with (tmp_path / "event_signatures.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["id_firma"] == "sig123"
    assert rows[0]["ocurrencias"] == "3"


def test_ip_statistics_csv_uses_spanish_headers_by_default(
    tmp_path: Path, sample_summary: AnalysisSummary
) -> None:
    reporter = CsvReporter()
    reporter.generate(sample_summary, tmp_path)
    with (tmp_path / "ip_statistics.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["direccion"] == "10.0.0.9"
    assert rows[0]["clasificacion"] == "private"


def test_event_signatures_csv_uses_english_headers_when_requested(
    tmp_path: Path, sample_summary_en: AnalysisSummary
) -> None:
    reporter = CsvReporter()
    reporter.generate(sample_summary_en, tmp_path)
    with (tmp_path / "event_signatures.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["signature_id"] == "sig123"
    assert rows[0]["occurrences"] == "3"


def test_ip_statistics_csv_uses_english_headers_when_requested(
    tmp_path: Path, sample_summary_en: AnalysisSummary
) -> None:
    reporter = CsvReporter()
    reporter.generate(sample_summary_en, tmp_path)
    with (tmp_path / "ip_statistics.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["address"] == "10.0.0.9"
    assert rows[0]["classification"] == "private"


def test_summary_csv_includes_language_row(tmp_path: Path, sample_summary: AnalysisSummary) -> None:
    reporter = CsvReporter()
    reporter.generate(sample_summary, tmp_path)
    with (tmp_path / "summary.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))
    metric_values = dict(rows[1:])
    assert metric_values["language"] == "es"
