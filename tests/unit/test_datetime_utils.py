from datetime import UTC, datetime

from hebron_log_analyzer.utils.datetime_utils import (
    choose_timeline_interval_seconds,
    parse_timestamp,
    to_iso8601,
)


def test_parse_timestamp_handles_none_and_empty() -> None:
    assert parse_timestamp(None) is None
    assert parse_timestamp("") is None
    assert parse_timestamp("   ") is None


def test_parse_timestamp_rejects_unparseable_text() -> None:
    assert parse_timestamp("definitely not a date") is None


def test_parse_timestamp_assumes_utc_for_naive_datetimes() -> None:
    parsed = parse_timestamp("2024-01-01 12:00:00")
    assert parsed is not None
    assert parsed.tzinfo is not None


def test_to_iso8601_handles_none() -> None:
    assert to_iso8601(None) is None


def test_to_iso8601_formats_in_utc() -> None:
    value = datetime(2024, 1, 1, 12, 0, 0, tzinfo=UTC)
    assert to_iso8601(value) == "2024-01-01T12:00:00+00:00"


def test_choose_timeline_interval_seconds_short_span_uses_minutes() -> None:
    assert choose_timeline_interval_seconds(60) == 60


def test_choose_timeline_interval_seconds_medium_span_uses_hours() -> None:
    assert choose_timeline_interval_seconds(3600 * 24) == 3600


def test_choose_timeline_interval_seconds_long_span_uses_days() -> None:
    assert choose_timeline_interval_seconds(3600 * 24 * 30) == 86400
