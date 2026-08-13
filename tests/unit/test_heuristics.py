from datetime import UTC, datetime, timedelta

from hebron_log_analyzer.analysis.heuristics import HeuristicEngine
from hebron_log_analyzer.config import DEFAULT_CONFIG
from hebron_log_analyzer.models import EventSignature, LogEntry, Severity

_BASE_TIME = datetime(2024, 1, 1, tzinfo=UTC)


def _entry(
    *,
    message: str = "generic message",
    ip_addresses: tuple[str, ...] = (),
    http_status: int | None = None,
    http_path: str | None = None,
    offset_seconds: int = 0,
) -> LogEntry:
    return LogEntry(
        timestamp=_BASE_TIME + timedelta(seconds=offset_seconds),
        severity=Severity.INFO,
        message=message,
        source=None,
        ip_addresses=ip_addresses,
        http_method="GET" if http_path else None,
        http_path=http_path,
        http_status=http_status,
        raw_line=message,
        file_name="app.log",
        line_number=offset_seconds + 1,
        parser_name="test",
        parsed_successfully=True,
    )


def test_repeated_auth_failures_fires_above_threshold() -> None:
    engine = HeuristicEngine(DEFAULT_CONFIG)
    entries = [
        _entry(message="Failed login for user x", ip_addresses=("10.0.0.9",), offset_seconds=i)
        for i in range(5)
    ]
    findings = engine.evaluate(entries, ())
    rule_ids = [f.rule_id for f in findings]
    assert "repeated-auth-failures" in rule_ids


def test_repeated_auth_failures_does_not_fire_below_threshold() -> None:
    engine = HeuristicEngine(DEFAULT_CONFIG)
    entries = [
        _entry(message="Failed login for user x", ip_addresses=("10.0.0.9",), offset_seconds=i)
        for i in range(2)
    ]
    findings = engine.evaluate(entries, ())
    assert "repeated-auth-failures" not in [f.rule_id for f in findings]


def test_http_5xx_spike_fires_when_ratio_and_count_exceed_threshold() -> None:
    engine = HeuristicEngine(DEFAULT_CONFIG)
    server_errors = [_entry(http_status=500, http_path="/x", offset_seconds=i) for i in range(10)]
    ok_responses = [_entry(http_status=200, http_path="/x", offset_seconds=i) for i in range(40)]
    findings = engine.evaluate(server_errors + ok_responses, ())
    assert "http-5xx-spike" in [f.rule_id for f in findings]


def test_repeated_404_from_single_ip() -> None:
    engine = HeuristicEngine(DEFAULT_CONFIG)
    entries = [
        _entry(http_status=404, http_path="/missing", ip_addresses=("10.0.0.5",), offset_seconds=i)
        for i in range(15)
    ]
    findings = engine.evaluate(entries, ())
    finding = next(f for f in findings if f.rule_id == "repeated-404-single-ip")
    assert finding.related_ips == ("10.0.0.5",)


def test_sensitive_path_probing() -> None:
    engine = HeuristicEngine(DEFAULT_CONFIG)
    entries = [
        _entry(http_status=404, http_path=path, ip_addresses=("10.0.0.6",))
        for path in ("/.env", "/wp-admin", "/.git/config")
    ]
    findings = engine.evaluate(entries, ())
    assert "sensitive-path-probing" in [f.rule_id for f in findings]


def test_critical_error_repetition_uses_event_signatures() -> None:
    engine = HeuristicEngine(DEFAULT_CONFIG)
    signature = EventSignature(
        signature_id="abc123",
        normalized_message="Database connection failed after <DURATION>",
        occurrences=6,
        severity=Severity.CRITICAL,
        first_seen=_BASE_TIME,
        last_seen=_BASE_TIME,
        sample_messages=("Database connection failed after 100 ms",),
        affected_files=("app.log",),
        related_ips=(),
    )
    findings = engine.evaluate([], (signature,))
    assert "critical-error-repetition" in [f.rule_id for f in findings]


def test_access_denied_repetition() -> None:
    engine = HeuristicEngine(DEFAULT_CONFIG)
    entries = [_entry(message="Access denied for resource", offset_seconds=i) for i in range(5)]
    findings = engine.evaluate(entries, ())
    assert "access-denied-repetition" in [f.rule_id for f in findings]


def test_no_findings_on_clean_data() -> None:
    engine = HeuristicEngine(DEFAULT_CONFIG)
    entries = [_entry(message="Everything is fine", offset_seconds=i) for i in range(3)]
    findings = engine.evaluate(entries, ())
    assert findings == ()
