"""Typed domain models shared across readers, parsers, analysis and reporting.

These models intentionally avoid any dependency on parsing or reporting
code so that they can be imported from anywhere in the package without
creating circular imports.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum


class Severity(StrEnum):
    """Normalized log severity levels, ordered from least to most severe."""

    TRACE = "TRACE"
    DEBUG = "DEBUG"
    INFO = "INFO"
    NOTICE = "NOTICE"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"
    ALERT = "ALERT"
    EMERGENCY = "EMERGENCY"
    UNKNOWN = "UNKNOWN"


class IPClassification(StrEnum):
    """RFC-based classification for an IP address, derived from :mod:`ipaddress`."""

    PUBLIC = "public"
    PRIVATE = "private"
    LOOPBACK = "loopback"
    LINK_LOCAL = "link-local"
    MULTICAST = "multicast"
    RESERVED = "reserved"
    UNSPECIFIED = "unspecified"
    INVALID = "invalid"


class LogFormat(StrEnum):
    """Identifiers for the log formats recognized by the parser registry."""

    JSON = "json"
    SYSLOG = "syslog"
    WEB_ACCESS = "web"
    GENERIC = "generic"
    AUTO = "auto"


class Language(StrEnum):
    """User-facing output language. Spanish is the default for this project."""

    ES = "es"
    EN = "en"


@dataclass(frozen=True, slots=True)
class LogEntry:
    """A single, normalized log record produced by a parser.

    ``raw_line`` is preserved (truncated by the reader if excessively long)
    so that reports can show evidence without re-reading the source file.
    """

    timestamp: datetime | None
    severity: Severity
    message: str
    source: str | None
    ip_addresses: tuple[str, ...]
    http_method: str | None
    http_path: str | None
    http_status: int | None
    raw_line: str
    file_name: str
    line_number: int
    parser_name: str
    parsed_successfully: bool


@dataclass(frozen=True, slots=True)
class EventSignature:
    """An aggregation of log entries whose normalized messages are equivalent."""

    signature_id: str
    normalized_message: str
    occurrences: int
    severity: Severity
    first_seen: datetime | None
    last_seen: datetime | None
    sample_messages: tuple[str, ...]
    affected_files: tuple[str, ...]
    related_ips: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class IPStatistic:
    """Aggregated behavior observed for a single IP address across all inputs."""

    address: str
    classification: IPClassification
    occurrences: int
    first_seen: datetime | None
    last_seen: datetime | None
    related_severities: tuple[Severity, ...]
    related_event_signatures: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class HeuristicFinding:
    """A transparent, non-conclusive observation surfaced by a heuristic rule.

    Findings are explicitly framed as leads requiring human validation, not
    as confirmed security incidents.
    """

    rule_id: str
    title: str
    description: str
    severity: Severity
    confidence: str
    evidence_count: int
    related_ips: tuple[str, ...]
    related_events: tuple[str, ...]
    first_seen: datetime | None
    last_seen: datetime | None
    recommendation: str
    false_positive_note: str


@dataclass(frozen=True, slots=True)
class TimelineBucket:
    """A single point in the aggregated event timeline."""

    bucket_start: datetime
    count: int


@dataclass(frozen=True, slots=True)
class HttpStatistics:
    """Aggregated HTTP-related statistics extracted from web access logs."""

    status_code_counts: tuple[tuple[int, int], ...]
    status_class_counts: tuple[tuple[str, int], ...]
    method_counts: tuple[tuple[str, int], ...]


@dataclass(frozen=True, slots=True)
class AnalysisSummary:
    """The complete, immutable result of analyzing one or more log files."""

    files_processed: int
    bytes_processed: int
    total_lines: int
    parsed_lines: int
    unparsed_lines: int
    start_time: datetime
    end_time: datetime
    severity_counts: tuple[tuple[Severity, int], ...]
    parser_counts: tuple[tuple[str, int], ...]
    source_counts: tuple[tuple[str, int], ...]
    file_counts: tuple[tuple[str, int], ...]
    top_events: tuple[EventSignature, ...]
    top_ips: tuple[IPStatistic, ...]
    http_statistics: HttpStatistics
    timeline: tuple[TimelineBucket, ...]
    timeline_interval: str
    heuristic_findings: tuple[HeuristicFinding, ...]
    warnings: tuple[str, ...]
    unparsed_samples: tuple[str, ...]
    first_event_time: datetime | None
    last_event_time: datetime | None
    events_without_timestamp: int
    processing_duration_seconds: float
    anonymized: bool
    language: Language

    @property
    def parse_success_rate(self) -> float:
        """Return the percentage (0-100) of lines that were parsed successfully."""
        if self.total_lines == 0:
            return 0.0
        return (self.parsed_lines / self.total_lines) * 100.0


@dataclass(slots=True)
class ParsedLineResult:
    """Mutable helper used internally while a parser processes a single line."""

    entry: LogEntry | None
    error: str | None = None


@dataclass(slots=True)
class AnalysisOptions:
    """Runtime options controlling how an analysis run behaves."""

    forced_format: LogFormat = LogFormat.AUTO
    recursive: bool = False
    anonymize: bool = False
    max_lines: int | None = None
    encoding: str = "utf-8"
    include_patterns: tuple[str, ...] = field(default_factory=tuple)
    exclude_patterns: tuple[str, ...] = field(default_factory=tuple)
    top_n: int = 10
    sample_size: int = 5
    debug: bool = False
    language: Language = Language.ES
