from datetime import UTC, datetime

from hebron_log_analyzer.analysis.event_signatures import EventSignatureEngine, normalize_message
from hebron_log_analyzer.models import LogEntry, Severity


def _entry(message: str, *, line_number: int = 1, ip_addresses: tuple[str, ...] = ()) -> LogEntry:
    return LogEntry(
        timestamp=datetime(2024, 1, 1, tzinfo=UTC),
        severity=Severity.WARNING,
        message=message,
        source=None,
        ip_addresses=ip_addresses,
        http_method=None,
        http_path=None,
        http_status=None,
        raw_line=message,
        file_name="app.log",
        line_number=line_number,
        parser_name="test",
        parsed_successfully=True,
    )


def test_normalizes_ip_and_user_value() -> None:
    normalized_a = normalize_message("Failed login for user john from 192.168.1.30")
    normalized_b = normalize_message("Failed login for user mary from 192.168.1.31")
    assert normalized_a == normalized_b == "Failed login for user <VALUE> from <IP>"


def test_normalizes_duration() -> None:
    normalized_a = normalize_message("Database connection failed after 1250 ms")
    normalized_b = normalize_message("Database connection failed after 980 ms")
    assert normalized_a == normalized_b == "Database connection failed after <DURATION>"


def test_does_not_over_normalize_distinct_messages() -> None:
    normalized_a = normalize_message("User created successfully")
    normalized_b = normalize_message("User deleted successfully")
    assert normalized_a != normalized_b


def test_engine_groups_equivalent_messages() -> None:
    engine = EventSignatureEngine()
    engine.add_entry(
        _entry(
            "Failed login for user john from 192.168.1.30",
            line_number=1,
            ip_addresses=("192.168.1.30",),
        )
    )
    engine.add_entry(
        _entry(
            "Failed login for user mary from 192.168.1.31",
            line_number=2,
            ip_addresses=("192.168.1.31",),
        )
    )
    engine.add_entry(_entry("Completely unrelated message", line_number=3))

    signatures = engine.build()
    assert len(signatures) == 2
    top = signatures[0]
    assert top.occurrences == 2
    assert top.related_ips == ("192.168.1.30", "192.168.1.31")
    assert top.affected_files == ("app.log",)


def test_signature_ids_are_stable_across_runs() -> None:
    engine_a = EventSignatureEngine()
    engine_a.add_entry(_entry("Failed login for user john from 192.168.1.30"))
    engine_b = EventSignatureEngine()
    engine_b.add_entry(_entry("Failed login for user mary from 192.168.1.31"))

    assert engine_a.build()[0].signature_id == engine_b.build()[0].signature_id
