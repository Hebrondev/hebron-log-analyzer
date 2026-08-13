from hebron_log_analyzer.models import LogFormat
from hebron_log_analyzer.parsers.registry import ParserRegistry


def test_detects_json_format() -> None:
    registry = ParserRegistry()
    sample = ['{"message": "a", "level": "info"}', '{"message": "b", "level": "warn"}']
    result = registry.detect(sample)
    assert result.parser.format_id is LogFormat.JSON


def test_detects_syslog_format() -> None:
    registry = ParserRegistry()
    sample = [
        "Jan 12 06:25:43 myhost sshd[1234]: Accepted password for root from 10.0.0.1 port 22 ssh2",
        "Jan 12 06:26:00 myhost cron[42]: session opened for user root",
    ]
    result = registry.detect(sample)
    assert result.parser.format_id is LogFormat.SYSLOG


def test_detects_web_access_format() -> None:
    registry = ParserRegistry()
    sample = [
        '127.0.0.1 - - [10/Oct/2023:13:55:36 -0700] "GET / HTTP/1.1" 200 100 "-" "curl"',
        '127.0.0.1 - - [10/Oct/2023:13:55:37 -0700] "GET /a HTTP/1.1" 200 100 "-" "curl"',
    ]
    result = registry.detect(sample)
    assert result.parser.format_id is LogFormat.WEB_ACCESS


def test_falls_back_to_generic_for_unstructured_text() -> None:
    registry = ParserRegistry()
    sample = ["Just some plain application output", "Another unrelated line of text"]
    result = registry.detect(sample)
    assert result.parser.format_id is LogFormat.GENERIC


def test_falls_back_to_generic_for_empty_sample() -> None:
    registry = ParserRegistry()
    result = registry.detect([])
    assert result.parser.format_id is LogFormat.GENERIC


def test_get_parser_by_explicit_format() -> None:
    registry = ParserRegistry()
    parser = registry.get_parser(LogFormat.JSON)
    assert parser.format_id is LogFormat.JSON
