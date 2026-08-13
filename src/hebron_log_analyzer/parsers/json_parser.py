"""Parser for JSON Lines log files (one JSON object per line)."""

from __future__ import annotations

import json
from typing import Any

from hebron_log_analyzer.analysis.ip_analysis import extract_ip_addresses
from hebron_log_analyzer.analysis.severity import normalize_severity
from hebron_log_analyzer.models import LogEntry, LogFormat, Severity
from hebron_log_analyzer.parsers.base import BaseLogParser
from hebron_log_analyzer.utils.datetime_utils import parse_timestamp

_TIMESTAMP_FIELDS = ("timestamp", "time", "datetime", "date", "@timestamp")
_SEVERITY_FIELDS = ("level", "severity", "log_level", "priority")
_MESSAGE_FIELDS = ("message", "msg", "event", "description")
_SOURCE_FIELDS = ("source", "service", "logger", "component", "application", "app")


class JsonLogParser(BaseLogParser):
    """Parses each line as an independent JSON object, mapping common field names."""

    format_id = LogFormat.JSON
    display_name = "JSON Lines"

    def _looks_like_match(self, line: str) -> bool:
        stripped = line.strip()
        if not (stripped.startswith("{") and stripped.endswith("}")):
            return False
        try:
            json.loads(stripped)
        except (json.JSONDecodeError, ValueError):
            return False
        return True

    def parse_line(self, raw_line: str, *, file_name: str, line_number: int) -> LogEntry:
        stripped = raw_line.strip()
        try:
            payload: Any = json.loads(stripped)
        except (json.JSONDecodeError, ValueError):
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

        if not isinstance(payload, dict):
            return LogEntry(
                timestamp=None,
                severity=Severity.UNKNOWN,
                message=str(payload),
                source=None,
                ip_addresses=extract_ip_addresses(stripped),
                http_method=None,
                http_path=None,
                http_status=None,
                raw_line=raw_line,
                file_name=file_name,
                line_number=line_number,
                parser_name=self.display_name,
                parsed_successfully=False,
            )

        timestamp_raw = _first_present(payload, _TIMESTAMP_FIELDS)
        severity_raw = _first_present(payload, _SEVERITY_FIELDS)
        message_raw = _first_present(payload, _MESSAGE_FIELDS)
        source_raw = _first_present(payload, _SOURCE_FIELDS)
        message = str(message_raw) if message_raw is not None else stripped

        return LogEntry(
            timestamp=parse_timestamp(str(timestamp_raw) if timestamp_raw is not None else None),
            severity=normalize_severity(str(severity_raw) if severity_raw is not None else None),
            message=message,
            source=str(source_raw) if source_raw is not None else None,
            ip_addresses=extract_ip_addresses(json.dumps(payload)),
            http_method=None,
            http_path=None,
            http_status=None,
            raw_line=raw_line,
            file_name=file_name,
            line_number=line_number,
            parser_name=self.display_name,
            parsed_successfully=True,
        )


def _first_present(payload: dict[str, Any], candidate_keys: tuple[str, ...]) -> Any | None:
    for key in candidate_keys:
        if key in payload and payload[key] is not None:
            return payload[key]
    return None
