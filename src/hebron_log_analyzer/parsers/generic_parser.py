"""Best-effort fallback parser for unstructured or unrecognized text logs.

This parser never rejects a non-empty line outright: it extracts whatever
structure it can find (timestamp, severity, HTTP details, IPs) and always
keeps the original message. It is the registry's fallback when no other
parser scores above its detection threshold.
"""

from __future__ import annotations

import re
from datetime import datetime

from hebron_log_analyzer.analysis.ip_analysis import extract_ip_addresses
from hebron_log_analyzer.analysis.severity import normalize_severity
from hebron_log_analyzer.models import LogEntry, LogFormat, Severity
from hebron_log_analyzer.parsers.base import BaseLogParser
from hebron_log_analyzer.utils.datetime_utils import parse_timestamp

_TIMESTAMP_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"),
    re.compile(r"\d{1,2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s+[+-]\d{4})?"),
    re.compile(r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\s+\d{4})?"),
    re.compile(r"\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}(?:\s*[AaPp][Mm])?"),
)

_SEVERITY_WORD_RE = re.compile(
    r"\b(TRACE|DEBUG|INFO|INFORMATION|NOTICE|WARN(?:ING)?|ERR(?:OR)?|SEVERE"
    r"|CRITICAL|CRIT|FATAL|ALERT|EMERG(?:ENCY)?|PANIC)\b",
    re.IGNORECASE,
)

_BRACKETED_SOURCE_RE = re.compile(r"\[([A-Za-z][\w.-]{1,40})\]")

_HTTP_REQUEST_RE = re.compile(
    r'"(?P<method>GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(?P<path>\S+)[^"]*"'
)
_HTTP_STATUS_RE = re.compile(r"\b([1-5]\d{2})\b")


class GenericTextParser(BaseLogParser):
    """Extracts whatever structure it can from arbitrary, unstructured log lines."""

    format_id = LogFormat.GENERIC
    display_name = "Generic Text"

    def _looks_like_match(self, line: str) -> bool:
        return bool(line.strip())

    def parse_line(self, raw_line: str, *, file_name: str, line_number: int) -> LogEntry:
        stripped = raw_line.strip()
        if not stripped:
            return LogEntry(
                timestamp=None,
                severity=Severity.UNKNOWN,
                message="",
                source=None,
                ip_addresses=(),
                http_method=None,
                http_path=None,
                http_status=None,
                raw_line=raw_line,
                file_name=file_name,
                line_number=line_number,
                parser_name=self.display_name,
                parsed_successfully=False,
            )

        timestamp = self._find_timestamp(stripped)
        severity = self._find_severity(stripped)
        source = self._find_source(stripped)
        http_method, http_path = self._find_http_request(stripped)
        http_status = self._find_http_status(stripped) if http_method else None

        return LogEntry(
            timestamp=timestamp,
            severity=severity,
            message=stripped,
            source=source,
            ip_addresses=extract_ip_addresses(stripped),
            http_method=http_method,
            http_path=http_path,
            http_status=http_status,
            raw_line=raw_line,
            file_name=file_name,
            line_number=line_number,
            parser_name=self.display_name,
            parsed_successfully=True,
        )

    @staticmethod
    def _find_timestamp(text: str) -> datetime | None:
        for pattern in _TIMESTAMP_PATTERNS:
            match = pattern.search(text)
            if match:
                return parse_timestamp(match.group(0))
        return None

    @staticmethod
    def _find_severity(text: str) -> Severity:
        match = _SEVERITY_WORD_RE.search(text)
        if not match:
            return Severity.UNKNOWN
        return normalize_severity(match.group(1))

    @staticmethod
    def _find_source(text: str) -> str | None:
        match = _BRACKETED_SOURCE_RE.search(text)
        return match.group(1) if match else None

    @staticmethod
    def _find_http_request(text: str) -> tuple[str | None, str | None]:
        match = _HTTP_REQUEST_RE.search(text)
        if not match:
            return None, None
        return match.group("method"), match.group("path")

    @staticmethod
    def _find_http_status(text: str) -> int | None:
        match = _HTTP_STATUS_RE.search(text)
        return int(match.group(1)) if match else None
