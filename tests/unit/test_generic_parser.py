from hebron_log_analyzer.models import Severity
from hebron_log_analyzer.parsers.generic_parser import GenericTextParser


def test_extracts_timestamp_severity_source_and_message() -> None:
    parser = GenericTextParser()
    line = "2024-01-01 12:00:00 [OrderService] INFO Order 123 processed successfully"
    entry = parser.parse_line(line, file_name="app.log", line_number=1)
    assert entry.parsed_successfully is True
    assert entry.timestamp is not None
    assert entry.severity is Severity.INFO
    assert entry.source == "OrderService"
    assert entry.message == line


def test_extracts_http_details_when_present() -> None:
    parser = GenericTextParser()
    line = 'client did "GET /api/v1/users" and got 200 back'
    entry = parser.parse_line(line, file_name="app.log", line_number=1)
    assert entry.http_method == "GET"
    assert entry.http_path == "/api/v1/users"
    assert entry.http_status == 200


def test_empty_line_is_unparsed() -> None:
    parser = GenericTextParser()
    entry = parser.parse_line("   ", file_name="app.log", line_number=1)
    assert entry.parsed_successfully is False


def test_line_without_structure_still_parses_as_message() -> None:
    parser = GenericTextParser()
    entry = parser.parse_line("just some free text", file_name="app.log", line_number=1)
    assert entry.parsed_successfully is True
    assert entry.severity is Severity.UNKNOWN
    assert entry.message == "just some free text"
