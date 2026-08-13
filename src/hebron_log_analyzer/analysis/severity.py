"""Normalization of the many severity spellings found in real-world logs."""

from __future__ import annotations

from hebron_log_analyzer.models import Severity

_ALIASES: dict[str, Severity] = {
    "TRACE": Severity.TRACE,
    "DEBUG": Severity.DEBUG,
    "INFO": Severity.INFO,
    "INFORMATION": Severity.INFO,
    "INFORMATIONAL": Severity.INFO,
    "NOTICE": Severity.NOTICE,
    "WARN": Severity.WARNING,
    "WARNING": Severity.WARNING,
    "ERROR": Severity.ERROR,
    "ERR": Severity.ERROR,
    "SEVERE": Severity.ERROR,
    "CRITICAL": Severity.CRITICAL,
    "CRIT": Severity.CRITICAL,
    "FATAL": Severity.CRITICAL,
    "ALERT": Severity.ALERT,
    "EMERGENCY": Severity.EMERGENCY,
    "EMERG": Severity.EMERGENCY,
    "PANIC": Severity.EMERGENCY,
}

# Numeric syslog severity levels (RFC 5424), from most to least severe.
_SYSLOG_NUMERIC: dict[int, Severity] = {
    0: Severity.EMERGENCY,
    1: Severity.ALERT,
    2: Severity.CRITICAL,
    3: Severity.ERROR,
    4: Severity.WARNING,
    5: Severity.NOTICE,
    6: Severity.INFO,
    7: Severity.DEBUG,
}


def normalize_severity(value: str | None) -> Severity:
    """Map a raw severity token to a :class:`Severity` member.

    Unrecognized or missing values become :data:`Severity.UNKNOWN` rather
    than being guessed, since inferring severity from partial context risks
    misleading conclusions.
    """
    if value is None:
        return Severity.UNKNOWN
    candidate = value.strip().upper()
    if not candidate:
        return Severity.UNKNOWN
    return _ALIASES.get(candidate, Severity.UNKNOWN)


def severity_from_syslog_level(level: int) -> Severity:
    """Map a numeric syslog severity level (0-7) to a :class:`Severity` member."""
    return _SYSLOG_NUMERIC.get(level, Severity.UNKNOWN)
