from hebron_log_analyzer.models import Severity
from hebron_log_analyzer.parsers.json_parser import JsonLogParser


def test_parses_well_formed_json_line() -> None:
    parser = JsonLogParser()
    line = (
        '{"timestamp": "2024-01-01T12:00:00Z", "level": "error", '
        '"message": "boom", "service": "api"}'
    )
    entry = parser.parse_line(line, file_name="app.jsonl", line_number=1)
    assert entry.parsed_successfully is True
    assert entry.severity is Severity.ERROR
    assert entry.message == "boom"
    assert entry.source == "api"
    assert entry.timestamp is not None


def test_maps_alternate_field_names() -> None:
    parser = JsonLogParser()
    line = '{"time": "2024-01-01T00:00:00Z", "severity": "WARN", "msg": "disk low", "logger": "disk-monitor"}'
    entry = parser.parse_line(line, file_name="app.jsonl", line_number=1)
    assert entry.severity is Severity.WARNING
    assert entry.message == "disk low"
    assert entry.source == "disk-monitor"


def test_invalid_json_is_marked_unparsed() -> None:
    parser = JsonLogParser()
    entry = parser.parse_line("not json at all", file_name="app.jsonl", line_number=1)
    assert entry.parsed_successfully is False


def test_detect_confidence_high_for_json_sample() -> None:
    parser = JsonLogParser()
    sample = ['{"message": "a"}', '{"message": "b"}']
    assert parser.detect_confidence(sample) == 1.0


def test_detect_confidence_zero_for_non_json_sample() -> None:
    parser = JsonLogParser()
    sample = ["plain text line one", "plain text line two"]
    assert parser.detect_confidence(sample) == 0.0
