from hebron_log_analyzer.analysis.severity import normalize_severity, severity_from_syslog_level
from hebron_log_analyzer.models import Severity


def test_normalizes_known_aliases() -> None:
    assert normalize_severity("WARN") is Severity.WARNING
    assert normalize_severity("ERR") is Severity.ERROR
    assert normalize_severity("FATAL") is Severity.CRITICAL
    assert normalize_severity("SEVERE") is Severity.ERROR
    assert normalize_severity("crit") is Severity.CRITICAL


def test_normalizes_case_insensitively() -> None:
    assert normalize_severity("info") is Severity.INFO
    assert normalize_severity("Warning") is Severity.WARNING


def test_unknown_or_missing_becomes_unknown() -> None:
    assert normalize_severity(None) is Severity.UNKNOWN
    assert normalize_severity("") is Severity.UNKNOWN
    assert normalize_severity("not-a-severity") is Severity.UNKNOWN


def test_syslog_numeric_levels() -> None:
    assert severity_from_syslog_level(0) is Severity.EMERGENCY
    assert severity_from_syslog_level(3) is Severity.ERROR
    assert severity_from_syslog_level(7) is Severity.DEBUG
    assert severity_from_syslog_level(99) is Severity.UNKNOWN
