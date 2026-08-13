from hebron_log_analyzer.models import Severity
from hebron_log_analyzer.parsers.web_access_parser import WebAccessParser


def test_parses_combined_log_format() -> None:
    parser = WebAccessParser()
    line = '127.0.0.1 - - [10/Oct/2023:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 2326 "-" "curl/7.68.0"'
    entry = parser.parse_line(line, file_name="access.log", line_number=1)
    assert entry.parsed_successfully is True
    assert entry.http_method == "GET"
    assert entry.http_path == "/index.html"
    assert entry.http_status == 200
    assert entry.severity is Severity.INFO
    assert "127.0.0.1" in entry.ip_addresses
    assert entry.timestamp is not None


def test_severity_reflects_status_class() -> None:
    parser = WebAccessParser()
    line = '10.0.0.5 - - [10/Oct/2023:13:55:36 -0700] "GET /missing HTTP/1.1" 404 0 "-" "curl"'
    entry = parser.parse_line(line, file_name="access.log", line_number=1)
    assert entry.severity is Severity.WARNING

    line_5xx = '10.0.0.5 - - [10/Oct/2023:13:55:36 -0700] "GET /crash HTTP/1.1" 503 0 "-" "curl"'
    entry_5xx = parser.parse_line(line_5xx, file_name="access.log", line_number=2)
    assert entry_5xx.severity is Severity.ERROR


def test_unrecognized_line_is_unparsed() -> None:
    parser = WebAccessParser()
    entry = parser.parse_line("not a web log line", file_name="access.log", line_number=1)
    assert entry.parsed_successfully is False
