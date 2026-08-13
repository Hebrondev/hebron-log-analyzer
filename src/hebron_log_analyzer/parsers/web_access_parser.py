"""Parser for Apache/Nginx access logs in the "combined" log format."""

from __future__ import annotations

import re

from hebron_log_analyzer.analysis.ip_analysis import extract_ip_addresses
from hebron_log_analyzer.models import LogEntry, LogFormat, Severity
from hebron_log_analyzer.parsers.base import BaseLogParser
from hebron_log_analyzer.utils.datetime_utils import parse_timestamp

_COMBINED_RE = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+"
    r"\[(?P<timestamp>[^\]]+)\]\s+"
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+(?P<protocol>[^"]+)"\s+'
    r"(?P<status>\d{3})\s+(?P<size>\S+)"
    r'(?:\s+"(?P<referrer>[^"]*)"\s+"(?P<agent>[^"]*)")?'
)


class WebAccessParser(BaseLogParser):
    """Parses Apache/Nginx "combined" format access log lines."""

    format_id = LogFormat.WEB_ACCESS
    display_name = "Web Access (combined)"

    def _looks_like_match(self, line: str) -> bool:
        return _COMBINED_RE.match(line) is not None

    def parse_line(self, raw_line: str, *, file_name: str, line_number: int) -> LogEntry:
        match = _COMBINED_RE.match(raw_line)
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

        status = int(match.group("status"))
        ip_addresses = extract_ip_addresses(match.group("ip"))

        return LogEntry(
            timestamp=parse_timestamp(match.group("timestamp").replace(":", " ", 1)),
            severity=_severity_from_status(status),
            message=f"{match.group('method')} {match.group('path')} -> {status}",
            source=None,
            ip_addresses=ip_addresses,
            http_method=match.group("method"),
            http_path=match.group("path"),
            http_status=status,
            raw_line=raw_line,
            file_name=file_name,
            line_number=line_number,
            parser_name=self.display_name,
            parsed_successfully=True,
        )


def _severity_from_status(status: int) -> Severity:
    if status >= 500:
        return Severity.ERROR
    if status >= 400:
        return Severity.WARNING
    return Severity.INFO
