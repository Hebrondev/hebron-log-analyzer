from hebron_log_analyzer.models import Severity
from hebron_log_analyzer.parsers.syslog_parser import SyslogParser


def test_parses_syslog_line_without_pri() -> None:
    parser = SyslogParser()
    line = "Jan 12 06:25:43 myhost sshd[1234]: Failed password for invalid user admin from 10.0.0.5 port 4444 ssh2"
    entry = parser.parse_line(line, file_name="syslog.log", line_number=1)
    assert entry.parsed_successfully is True
    assert entry.source == "sshd"
    assert entry.timestamp is not None
    assert "10.0.0.5" in entry.ip_addresses


def test_parses_syslog_line_with_pri_severity() -> None:
    parser = SyslogParser()
    line = "<34>Jan 12 06:25:43 myhost su: authentication failure"
    entry = parser.parse_line(line, file_name="syslog.log", line_number=1)
    assert entry.parsed_successfully is True
    assert entry.severity is Severity.CRITICAL


def test_unrecognized_line_is_unparsed() -> None:
    parser = SyslogParser()
    entry = parser.parse_line("this is not syslog formatted", file_name="syslog.log", line_number=1)
    assert entry.parsed_successfully is False


def test_detect_confidence_high_for_syslog_sample() -> None:
    parser = SyslogParser()
    sample = [
        "Jan 12 06:25:43 myhost sshd[1234]: Accepted password for root from 10.0.0.1 port 22 ssh2",
        "Jan 12 06:26:00 myhost cron[42]: session opened for user root",
    ]
    assert parser.detect_confidence(sample) == 1.0
