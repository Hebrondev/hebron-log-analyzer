"""Builds a time-bucketed event timeline with an automatically chosen interval."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime

from hebron_log_analyzer.models import LogEntry, TimelineBucket
from hebron_log_analyzer.utils.datetime_utils import choose_timeline_interval_seconds


def build_timeline(entries: list[LogEntry]) -> tuple[tuple[TimelineBucket, ...], str]:
    """Bucket every timestamped entry into a readable timeline.

    Returns the ordered buckets alongside a human-readable label for the
    chosen interval (``"minute"``, ``"hour"`` or ``"day"``).
    """
    timestamps = [entry.timestamp for entry in entries if entry.timestamp is not None]
    if not timestamps:
        return (), "hour"

    earliest = min(timestamps)
    latest = max(timestamps)
    span_seconds = max((latest - earliest).total_seconds(), 0.0)
    interval_seconds = choose_timeline_interval_seconds(span_seconds)
    interval_label = {60: "minute", 3600: "hour", 86400: "day"}[interval_seconds]

    counts: Counter[datetime] = Counter()
    for timestamp in timestamps:
        bucket_start = _floor_to_interval(timestamp, interval_seconds)
        counts[bucket_start] += 1

    ordered_buckets = tuple(
        TimelineBucket(bucket_start=bucket_start, count=count)
        for bucket_start, count in sorted(counts.items())
    )
    return ordered_buckets, interval_label


def _floor_to_interval(timestamp: datetime, interval_seconds: int) -> datetime:
    aware = timestamp.astimezone(UTC)
    epoch_seconds = int(aware.timestamp())
    floored = (epoch_seconds // interval_seconds) * interval_seconds
    return datetime.fromtimestamp(floored, tz=UTC)
