"""Aggregate statistics computed over a collection of parsed log entries."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from hebron_log_analyzer.analysis.ip_analysis import classify_ip
from hebron_log_analyzer.models import HttpStatistics, IPStatistic, LogEntry, Severity


def count_by_severity(entries: list[LogEntry]) -> tuple[tuple[Severity, int], ...]:
    """Return severity counts ordered from most to least frequent."""
    counter = Counter(entry.severity for entry in entries)
    return tuple(sorted(counter.items(), key=lambda item: item[1], reverse=True))


def count_by_parser(entries: list[LogEntry]) -> tuple[tuple[str, int], ...]:
    """Return parser usage counts ordered from most to least frequent."""
    counter = Counter(entry.parser_name for entry in entries)
    return tuple(sorted(counter.items(), key=lambda item: item[1], reverse=True))


def count_by_source(entries: list[LogEntry]) -> tuple[tuple[str, int], ...]:
    """Return counts grouped by the entry's ``source`` field, skipping unknown sources."""
    counter = Counter(entry.source for entry in entries if entry.source)
    return tuple(sorted(counter.items(), key=lambda item: item[1], reverse=True))


def count_by_file(entries: list[LogEntry]) -> tuple[tuple[str, int], ...]:
    """Return the number of entries contributed by each source file."""
    counter = Counter(entry.file_name for entry in entries)
    return tuple(sorted(counter.items(), key=lambda item: item[1], reverse=True))


def build_http_statistics(entries: list[LogEntry]) -> HttpStatistics:
    """Summarize HTTP status codes, status classes, and methods across ``entries``."""
    status_counter: Counter[int] = Counter()
    class_counter: Counter[str] = Counter()
    method_counter: Counter[str] = Counter()

    for entry in entries:
        if entry.http_status is not None:
            status_counter[entry.http_status] += 1
            class_counter[_status_class(entry.http_status)] += 1
        if entry.http_method is not None:
            method_counter[entry.http_method] += 1

    return HttpStatistics(
        status_code_counts=tuple(sorted(status_counter.items(), key=lambda i: i[1], reverse=True)),
        status_class_counts=tuple(sorted(class_counter.items())),
        method_counts=tuple(sorted(method_counter.items(), key=lambda i: i[1], reverse=True)),
    )


def _status_class(status: int) -> str:
    return f"{status // 100}xx"


@dataclass(slots=True)
class _MutableIpStat:
    occurrences: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    severities: set[Severity] = field(default_factory=set)
    signatures: set[str] = field(default_factory=set)


def build_ip_statistics(
    entries: list[LogEntry],
    entry_signature_ids: dict[tuple[str, int], str],
) -> tuple[IPStatistic, ...]:
    """Aggregate per-IP behavior across all entries.

    ``entry_signature_ids`` maps ``(file_name, line_number)`` to the
    signature id the entry was grouped under, so related event signatures
    can be attached without a second pass over messages.
    """
    stats: dict[str, _MutableIpStat] = defaultdict(_MutableIpStat)
    for entry in entries:
        signature_id = entry_signature_ids.get((entry.file_name, entry.line_number))
        for address in entry.ip_addresses:
            stat = stats[address]
            stat.occurrences += 1
            stat.severities.add(entry.severity)
            if signature_id:
                stat.signatures.add(signature_id)
            if entry.timestamp is not None:
                if stat.first_seen is None or entry.timestamp < stat.first_seen:
                    stat.first_seen = entry.timestamp
                if stat.last_seen is None or entry.timestamp > stat.last_seen:
                    stat.last_seen = entry.timestamp

    results = [
        IPStatistic(
            address=address,
            classification=classify_ip(address),
            occurrences=stat.occurrences,
            first_seen=stat.first_seen,
            last_seen=stat.last_seen,
            related_severities=tuple(sorted(stat.severities, key=lambda s: s.value)),
            related_event_signatures=tuple(sorted(stat.signatures)),
        )
        for address, stat in stats.items()
    ]
    return tuple(sorted(results, key=lambda item: item.occurrences, reverse=True))
