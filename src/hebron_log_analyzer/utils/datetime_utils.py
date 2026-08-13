"""Timestamp parsing and formatting helpers.

Log files use a wide variety of timestamp formats. This module centralizes
best-effort parsing so parsers do not each reimplement the same fallbacks.
"""

from __future__ import annotations

from datetime import UTC, datetime

from dateutil import parser as dateutil_parser


def parse_timestamp(value: str | None) -> datetime | None:
    """Best-effort parse of a timestamp string into a timezone-aware ``datetime``.

    Returns ``None`` when ``value`` is empty or cannot be interpreted as a
    date. Naive datetimes are assumed to be UTC for consistent comparisons.
    """
    if not value:
        return None
    candidate = value.strip()
    if not candidate:
        return None
    try:
        parsed = dateutil_parser.parse(candidate, fuzzy=False)
    except (ValueError, OverflowError, TypeError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def to_iso8601(value: datetime | None) -> str | None:
    """Format ``value`` as an ISO 8601 string in UTC, or ``None`` if absent."""
    if value is None:
        return None
    return value.astimezone(UTC).isoformat()


def choose_timeline_interval_seconds(span_seconds: float) -> int:
    """Pick a human-friendly bucket size (in seconds) for a timeline spanning ``span_seconds``.

    Short spans are bucketed by minute, medium spans by hour, and long
    spans by day, keeping the number of buckets in a report readable.
    """
    one_minute = 60
    one_hour = 3600
    one_day = 86400
    if span_seconds <= one_hour * 3:
        return one_minute
    if span_seconds <= one_day * 3:
        return one_hour
    return one_day
