from pathlib import Path

from hebron_log_analyzer.analysis.engine import AnalysisEngine
from hebron_log_analyzer.models import AnalysisOptions

FIXTURES = Path(__file__).parent.parent / "fixtures"


def test_analyze_single_text_file() -> None:
    engine = AnalysisEngine()
    summary = engine.analyze([FIXTURES / "sample_app.log"], AnalysisOptions())

    assert summary.files_processed == 1
    assert summary.total_lines == 10
    assert summary.parsed_lines == 10  # generic parser accepts every non-empty line
    assert summary.parsed_lines + summary.unparsed_lines == summary.total_lines


def test_analyze_finds_repeated_auth_failure_heuristic() -> None:
    engine = AnalysisEngine()
    summary = engine.analyze([FIXTURES / "sample_app.log"], AnalysisOptions())
    rule_ids = [finding.rule_id for finding in summary.heuristic_findings]
    assert "repeated-auth-failures" in rule_ids


def test_analyze_groups_duration_events_into_one_signature() -> None:
    engine = AnalysisEngine()
    summary = engine.analyze([FIXTURES / "sample_app.log"], AnalysisOptions())
    matching = [
        event
        for event in summary.top_events
        if "Database connection failed after" in event.normalized_message
    ]
    assert len(matching) == 1
    assert matching[0].occurrences == 2


def test_analyze_jsonl_counts_unparsed_line() -> None:
    engine = AnalysisEngine()
    summary = engine.analyze([FIXTURES / "sample_structured.jsonl"], AnalysisOptions())
    assert summary.unparsed_lines == 1
    assert summary.parsed_lines == 3


def test_analyze_with_max_lines_stops_early() -> None:
    engine = AnalysisEngine()
    summary = engine.analyze([FIXTURES / "sample_app.log"], AnalysisOptions(max_lines=3))
    assert summary.total_lines == 3
