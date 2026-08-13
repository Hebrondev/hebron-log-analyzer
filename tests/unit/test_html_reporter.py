import dataclasses
import re
from pathlib import Path

from hebron_log_analyzer.models import AnalysisSummary
from hebron_log_analyzer.reporting.html_reporter import HtmlReporter

_SEVERITY_FILL_WIDTH_RE = re.compile(r'bar-fill sev-fill-\w+" style="width: ([0-9.]+)%')
_TIMELINE_ROW_TITLE_RE = re.compile(r'timeline-row" title="([^"]+)"')

# Tokens allowed to remain in English within the Spanish HTML report: proper
# nouns, format/report identifiers, CLI flags, HTTP codes/methods, and
# technical/rule_id values that must not be translated (see localization.py).
_ALLOWED_ENGLISH_TOKENS = (
    "Hebron Log Analyzer",
    "GET",
    "sig123",
    "repeated-auth-failures",
    "auth.log",
    "10.0.0.9",
    "IP-",
)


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


def test_html_lang_attribute_matches_summary_language(
    tmp_path: Path, sample_summary: AnalysisSummary, sample_summary_en: AnalysisSummary
) -> None:
    reporter = HtmlReporter()
    es_content = reporter.generate(sample_summary, tmp_path)[0].read_text(encoding="utf-8")
    assert '<html lang="es">' in es_content

    en_content = reporter.generate(sample_summary_en, tmp_path)[0].read_text(encoding="utf-8")
    assert '<html lang="en">' in en_content


def test_html_includes_key_sections_in_spanish(
    tmp_path: Path, sample_summary: AnalysisSummary
) -> None:
    reporter = HtmlReporter()
    paths = reporter.generate(sample_summary, tmp_path)
    content = paths[0].read_text(encoding="utf-8")
    for expected in (
        "Informe de análisis",
        "¿Qué hace este analizador?",
        "Resumen ejecutivo",
        "Cómo interpretar este reporte",
        "Calidad del procesamiento",
        "Distribución por severidad",
        "Línea de tiempo",
        "Eventos más frecuentes",
        "Direcciones IP principales",
        "Estadísticas HTTP",
        "Hallazgos heurísticos",
        "Archivos procesados",
        "Metodología",
        "Limitaciones",
        "Privacidad",
        "Analiza únicamente archivos de log que te pertenezcan o que estés autorizado a revisar.",
    ):
        assert expected in content


def test_html_includes_key_sections_in_english(
    tmp_path: Path, sample_summary_en: AnalysisSummary
) -> None:
    reporter = HtmlReporter()
    paths = reporter.generate(sample_summary_en, tmp_path)
    content = paths[0].read_text(encoding="utf-8")
    for expected in (
        "Analysis Report",
        "What does this analyzer do?",
        "Executive Summary",
        "How to interpret this report",
        "Parsing Quality",
        "Severity Distribution",
        "Timeline",
        "Top Event Signatures",
        "Top IP Addresses",
        "HTTP Statistics",
        "Heuristic Findings",
        "Files Processed",
        "Methodology",
        "Limitations",
        "Privacy Notice",
        "Only analyze log files you own or are authorized to review.",
    ):
        assert expected in content


def test_html_localizes_heuristic_finding_text(
    tmp_path: Path, sample_summary: AnalysisSummary, sample_summary_en: AnalysisSummary
) -> None:
    reporter = HtmlReporter()
    es_content = reporter.generate(sample_summary, tmp_path)[0].read_text(encoding="utf-8")
    assert "Fallos de autenticación repetidos" in es_content
    assert "Repeated authentication failures" not in es_content

    en_content = reporter.generate(sample_summary_en, tmp_path)[0].read_text(encoding="utf-8")
    assert "Repeated authentication failures" in en_content


def test_how_to_read_renders_emphasis_not_literal_tags(
    tmp_path: Path, sample_summary: AnalysisSummary, sample_summary_en: AnalysisSummary
) -> None:
    reporter = HtmlReporter()
    for summary in (sample_summary, sample_summary_en):
        content = reporter.generate(summary, tmp_path)[0].read_text(encoding="utf-8")
        assert "&lt;strong&gt;" not in content
        assert "&lt;em&gt;" not in content
        assert "<strong>INFO</strong>" in content or "<strong>ADVERTENCIA</strong>" in content


def test_methodology_and_anonymize_note_render_code_tags_not_literal(
    tmp_path: Path, sample_summary: AnalysisSummary
) -> None:
    reporter = HtmlReporter()
    summary = sample_summary
    content = reporter.generate(summary, tmp_path)[0].read_text(encoding="utf-8")
    assert "&lt;code&gt;" not in content
    assert "<code>docs/security-and-privacy.md</code>" in content


def test_severity_bars_have_nonzero_widths_when_counts_present(
    tmp_path: Path, sample_summary: AnalysisSummary
) -> None:
    reporter = HtmlReporter()
    content = reporter.generate(sample_summary, tmp_path)[0].read_text(encoding="utf-8")
    widths = [float(value) for value in _SEVERITY_FILL_WIDTH_RE.findall(content)]
    assert widths, "expected at least one severity bar in the rendered report"
    assert all(width > 0.0 for width in widths)


def test_severity_percentages_sum_to_roughly_one_hundred(
    tmp_path: Path, sample_summary: AnalysisSummary
) -> None:
    reporter = HtmlReporter()
    content = reporter.generate(sample_summary, tmp_path)[0].read_text(encoding="utf-8")
    percents = [
        float(value)
        for value in re.findall(r"\(([0-9]+\.[0-9])%\)", content)
        if float(value) <= 100
    ]
    # sample_summary has severity_counts (WARNING, 3) and (INFO, 6): 33.3% and 66.7%.
    assert any(abs(p - 33.3) < 0.2 for p in percents)
    assert any(abs(p - 66.7) < 0.2 for p in percents)


def test_marker_legend_appears_with_all_expected_markers(
    tmp_path: Path, sample_summary: AnalysisSummary, sample_summary_en: AnalysisSummary
) -> None:
    reporter = HtmlReporter()
    for summary in (sample_summary, sample_summary_en):
        content = reporter.generate(summary, tmp_path)[0].read_text(encoding="utf-8")
        assert "legend-box" in content
        # Markers are plain text rendered through autoescaping, so the HTML
        # source contains the escaped form (browsers display it as "<NUM>").
        for marker in ("NUM", "IP", "VALUE", "TIMESTAMP", "DURATION", "PORT"):
            assert f"&lt;{marker}&gt;" in content


def test_privacy_section_has_expected_visual_elements(
    tmp_path: Path, sample_summary: AnalysisSummary
) -> None:
    reporter = HtmlReporter()
    content = reporter.generate(sample_summary, tmp_path)[0].read_text(encoding="utf-8")
    assert "privacy-box" in content
    assert "privacy-icon" in content
    for icon in ("🔒", "🎭", "⚠️", "👀"):
        assert icon in content
    assert "Analiza únicamente archivos de log" in content


def test_privacy_section_shows_active_anonymization_point_when_anonymized(
    tmp_path: Path, sample_summary: AnalysisSummary
) -> None:
    reporter = HtmlReporter()
    anonymized_summary = dataclasses.replace(sample_summary, anonymized=True)
    content = reporter.generate(anonymized_summary, tmp_path)[0].read_text(encoding="utf-8")
    assert "✅" in content
    assert "IP-001" in content


def test_timeline_rows_have_legible_period_labels(
    tmp_path: Path, sample_summary: AnalysisSummary
) -> None:
    reporter = HtmlReporter()
    content = reporter.generate(sample_summary, tmp_path)[0].read_text(encoding="utf-8")
    titles = _TIMELINE_ROW_TITLE_RE.findall(content)
    assert titles, "expected at least one timeline row"
    # sample_summary's single bucket is 2024-01-01, bucketed by hour.
    assert any("2024-01-01" in title for title in titles)


def test_spanish_html_has_no_unexpected_english_section_titles(
    tmp_path: Path, sample_summary: AnalysisSummary
) -> None:
    reporter = HtmlReporter()
    content = reporter.generate(sample_summary, tmp_path)[0].read_text(encoding="utf-8")
    stripped = content
    for token in _ALLOWED_ENGLISH_TOKENS:
        stripped = stripped.replace(token, "")
    for english_title in (
        "Executive Summary",
        "Severity Distribution",
        "Top Event Signatures",
        "Top IP Addresses",
        "HTTP Statistics",
        "Heuristic Findings",
        "Files Processed",
        "Methodology",
        "Limitations",
        "Privacy Notice",
    ):
        assert english_title not in stripped
