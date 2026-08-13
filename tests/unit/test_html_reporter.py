from pathlib import Path

from hebron_log_analyzer.models import AnalysisSummary
from hebron_log_analyzer.reporting.html_reporter import HtmlReporter


def test_generate_writes_self_contained_html(
    tmp_path: Path, sample_summary: AnalysisSummary
) -> None:
    reporter = HtmlReporter()
    paths = reporter.generate(sample_summary, tmp_path)
    assert paths == (tmp_path / "analysis.html",)
    content = paths[0].read_text(encoding="utf-8")
    assert "<html" in content
    assert "http://" not in content
    assert "https://" not in content
    assert "cdn." not in content.lower()


def test_html_escapes_untrusted_sample_content(
    tmp_path: Path, sample_summary: AnalysisSummary
) -> None:
    reporter = HtmlReporter()
    paths = reporter.generate(sample_summary, tmp_path)
    content = paths[0].read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;" in content


def test_html_includes_key_sections(tmp_path: Path, sample_summary: AnalysisSummary) -> None:
    reporter = HtmlReporter()
    paths = reporter.generate(sample_summary, tmp_path)
    content = paths[0].read_text(encoding="utf-8")
    for expected in (
        "Executive Summary",
        "Severity Distribution",
        "Top Event Signatures",
        "Top IP Addresses",
        "HTTP Statistics",
        "Heuristic Findings",
        "Methodology",
        "Limitations",
        "Privacy Notice",
        "Only analyze log files you own or are authorized to review.",
    ):
        assert expected in content
