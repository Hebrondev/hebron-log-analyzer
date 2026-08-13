"""Extensible log format parsers and the registry used to select among them."""

from __future__ import annotations

from hebron_log_analyzer.parsers.base import BaseLogParser
from hebron_log_analyzer.parsers.generic_parser import GenericTextParser
from hebron_log_analyzer.parsers.json_parser import JsonLogParser
from hebron_log_analyzer.parsers.registry import DetectionResult, ParserRegistry
from hebron_log_analyzer.parsers.syslog_parser import SyslogParser
from hebron_log_analyzer.parsers.web_access_parser import WebAccessParser

__all__ = [
    "BaseLogParser",
    "DetectionResult",
    "GenericTextParser",
    "JsonLogParser",
    "ParserRegistry",
    "SyslogParser",
    "WebAccessParser",
]
