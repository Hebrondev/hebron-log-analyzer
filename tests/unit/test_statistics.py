from datetime import UTC, datetime

from hebron_log_analyzer.analysis.statistics import (
    build_http_statistics,
    build_ip_statistics,
    count_by_file,
    count_by_severity,
)
from hebron_log_analyzer.models import IPClassification, LogEntry, Severity


def _entry(
    *,
    severity: Severity = Severity.INFO,
    ip_addresses: tuple[str, ...] = (),
    http_status: int | None = None,
    http_method: str | None = None,
    file_name: str = "app.log",
    line_number: int = 1,
) -> LogEntry:
    return LogEntry(
        timestamp=datetime(2024, 1, 1, tzinfo=UTC),
        severity=severity,
        message="msg",
        source=None,
        ip_addresses=ip_addresses,
        http_method=http_method,
        http_path=None,
        http_status=http_status,
        raw_line="msg",
        file_name=file_name,
        line_number=line_number,
        parser_name="test",
        parsed_successfully=True,
    )


def test_count_by_severity_orders_most_frequent_first() -> None:
    entries = [
        _entry(severity=Severity.ERROR),
        _entry(severity=Severity.ERROR),
        _entry(severity=Severity.INFO),
    ]
    counts = count_by_severity(entries)
    assert counts[0] == (Severity.ERROR, 2)


def test_count_by_file() -> None:
    entries = [_entry(file_name="a.log"), _entry(file_name="a.log"), _entry(file_name="b.log")]
    counts = dict(count_by_file(entries))
    assert counts == {"a.log": 2, "b.log": 1}


def test_build_ip_statistics_classifies_and_counts() -> None:
    entries = [
        _entry(ip_addresses=("10.0.0.1",), line_number=1),
        _entry(ip_addresses=("10.0.0.1",), line_number=2),
        _entry(ip_addresses=("8.8.8.8",), line_number=3),
    ]
    stats = build_ip_statistics(entries, {})
    by_address = {stat.address: stat for stat in stats}
    assert by_address["10.0.0.1"].occurrences == 2
    assert by_address["10.0.0.1"].classification is IPClassification.PRIVATE
    assert by_address["8.8.8.8"].classification is IPClassification.PUBLIC


def test_build_http_statistics_classes_and_methods() -> None:
    entries = [
        _entry(http_status=200, http_method="GET"),
        _entry(http_status=404, http_method="GET"),
        _entry(http_status=500, http_method="POST"),
    ]
    stats = build_http_statistics(entries)
    class_counts = dict(stats.status_class_counts)
    assert class_counts["2xx"] == 1
    assert class_counts["4xx"] == 1
    assert class_counts["5xx"] == 1
    method_counts = dict(stats.method_counts)
    assert method_counts["GET"] == 2
    assert method_counts["POST"] == 1
