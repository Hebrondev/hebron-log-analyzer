"""Parser for BSD-style syslog (RFC 3164) log lines."""

from __future__ import annotations

import re

from hebron_log_analyzer.analysis.ip_analysis import extract_ip_addresses
from hebron_log_analyzer.analysis.severity import severity_from_syslog_level
from hebron_log_analyzer.models import LogEntry, LogFormat, Severity
from hebron_log_analyzer.parsers.base import BaseLogParser
from hebron_log_analyzer.utils.datetime_utils import parse_timestamp

_SYSLOG_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?"
    r"(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<tag>[\w./-]+?)(?:\[(?P<pid>\d+)\])?:\s?"
    r"(?P<message>.*)$"
)


class SyslogParser(BaseLogParser):
    """Parses classic BSD syslog lines, optionally prefixed with a ``<PRI>`` value."""

    format_id = LogFormat.SYSLOG
    display_name = "Syslog"

    def _looks_like_match(self, line: str) -> bool:
        return _SYSLOG_RE.match(line) is not None

    def parse_line(self, raw_line: str, *, file_name: str, line_number: int) -> LogEntry:
        match = _SYSLOG_RE.match(raw_line)
        if match is None:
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

        pri = match.group("pri")
        severity = severity_from_syslog_level(int(pri) % 8) if pri is not None else Severity.UNKNOWN
        message = match.group("message")

        return LogEntry(
            timestamp=parse_timestamp(match.group("timestamp")),
            severity=severity,
            message=message,
            source=match.group("tag"),
            ip_addresses=extract_ip_addresses(raw_line),
            http_method=None,
            http_path=None,
            http_status=None,
            raw_line=raw_line,
            file_name=file_name,
            line_number=line_number,
            parser_name=self.display_name,
            parsed_successfully=True,
        )
