import json
from pathlib import Path

from hebron_log_analyzer.models import AnalysisSummary
from hebron_log_analyzer.reporting.base import SCHEMA_VERSION
from hebron_log_analyzer.reporting.json_reporter import JsonReporter, build_json_payload


def test_payload_includes_schema_version(sample_summary: AnalysisSummary) -> None:
    payload = build_json_payload(sample_summary)
    assert payload["schema_version"] == SCHEMA_VERSION


def test_payload_is_fully_json_serializable(sample_summary: AnalysisSummary) -> None:
    payload = build_json_payload(sample_summary)
    serialized = json.dumps(payload)
    assert "sig123" in serialized
    assert "10.0.0.9" in serialized


def test_generate_writes_valid_utf8_json(tmp_path: Path, sample_summary: AnalysisSummary) -> None:
    reporter = JsonReporter()
    paths = reporter.generate(sample_summary, tmp_path)
    assert paths == (tmp_path / "analysis.json",)
    content = paths[0].read_text(encoding="utf-8")
    data = json.loads(content)
    assert data["summary"]["files_processed"] == 1
    assert data["top_events"][0]["signature_id"] == "sig123"


def test_timestamps_are_iso8601(tmp_path: Path, sample_summary: AnalysisSummary) -> None:
    reporter = JsonReporter()
    paths = reporter.generate(sample_summary, tmp_path)
    data = json.loads(paths[0].read_text(encoding="utf-8"))
    assert data["summary"]["start_time"].startswith("2024-01-01")


def test_language_field_reflects_spanish_default(sample_summary: AnalysisSummary) -> None:
    payload = build_json_payload(sample_summary)
    assert payload["language"] == "es"


def test_language_field_reflects_english_when_requested(
    sample_summary_en: AnalysisSummary,
) -> None:
    payload = build_json_payload(sample_summary_en)
    assert payload["language"] == "en"


def test_severity_stays_english_regardless_of_language(
    sample_summary: AnalysisSummary,
) -> None:
    """Technical schema fields (severity) must stay English even in the Spanish report."""
    payload = build_json_payload(sample_summary)
    assert payload["heuristic_findings"][0]["severity"] == "WARNING"


def test_heuristic_narrative_fields_are_localized(
    sample_summary: AnalysisSummary, sample_summary_en: AnalysisSummary
) -> None:
    es_payload = build_json_payload(sample_summary)
    en_payload = build_json_payload(sample_summary_en)
    assert es_payload["heuristic_findings"][0]["title"] == "Fallos de autenticación repetidos"
    assert en_payload["heuristic_findings"][0]["title"] == "Repeated authentication failures"
    # rule_id is a stable technical key and must not change across languages.
    assert (
        es_payload["heuristic_findings"][0]["rule_id"]
        == en_payload["heuristic_findings"][0]["rule_id"]
        == "repeated-auth-failures"
    )
