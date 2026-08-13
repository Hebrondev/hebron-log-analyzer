"""Groups equivalent log messages into stable :class:`EventSignature` records.

Normalization is intentionally conservative: only substrings with strong,
unambiguous evidence of being a variable value (timestamps, IPs, UUIDs,
hashes, durations, ports, memory addresses, and a small set of
keyword-anchored identifiers) are replaced with placeholders. This avoids
collapsing messages that are technically different into the same
signature.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime

from hebron_log_analyzer.config import DEFAULT_CONFIG
from hebron_log_analyzer.models import EventSignature, LogEntry, Severity
from hebron_log_analyzer.utils.sanitization import truncate_line

# Order matters: more specific patterns must run before generic ones so that,
# for example, an IP address is not partially consumed by the numeric-id rule.
_NORMALIZATION_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"),
        "<TIMESTAMP>",
    ),
    (re.compile(r"\d{1,2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s+[+-]\d{4})?"), "<TIMESTAMP>"),
    (re.compile(r"\b[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"), "<TIMESTAMP>"),
    (
        re.compile(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
        ),
        "<UUID>",
    ),
    (re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])"), "<IP>"),
    (re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:.])"), "<IP>"),
    # Only rewrite the token after "user"/"account" when a strong, unambiguous anchor
    # (a phrase like "for user", or an explicit key such as "username=") indicates it
    # is genuinely a variable identifier, not an ordinary sentence like "User created".
    (re.compile(r"(?i)\bfor\s+user\s+[\w.@-]+"), "for user <VALUE>"),
    (re.compile(r"(?i)\b(username|user_id|account_id|account)\s*[:=]\s*[\w.@-]+"), r"\1=<VALUE>"),
    (re.compile(r"\b0x[0-9a-fA-F]{4,}\b"), "<ADDR>"),
    (re.compile(r"(?i)\bsession[_-]?id[:=]?\s*[\w-]+"), "session_id=<SESSION_ID>"),
    (re.compile(r"(?i)\brequest[_-]?id[:=]?\s*[\w-]+"), "request_id=<REQUEST_ID>"),
    (re.compile(r"\b[0-9a-fA-F]{16,}\b"), "<HASH>"),
    (
        re.compile(
            r"(?i)\b\d+(?:\.\d+)?\s?(?:ms|milliseconds|seconds|secs|sec|s|minutes|mins|min)\b"
        ),
        "<DURATION>",
    ),
    (re.compile(r"(?i)\bport\s+\d{1,5}\b"), "port <PORT>"),
    (re.compile(r"(?<!\d)\d{2,}(?!\d)"), "<NUM>"),
)

_WHITESPACE_RE = re.compile(r"\s+")


def normalize_message(message: str) -> str:
    """Apply the conservative normalization pipeline to ``message``.

    The result groups messages that differ only in variable data (an IP,
    a timestamp, a duration, ...) while leaving structurally different
    messages untouched.
    """
    normalized = message
    for pattern, replacement in _NORMALIZATION_RULES:
        normalized = pattern.sub(replacement, normalized)
    return _WHITESPACE_RE.sub(" ", normalized).strip()


def compute_signature_id(normalized_message: str) -> str:
    """Derive a stable, short identifier for a normalized message."""
    digest = hashlib.sha256(normalized_message.encode("utf-8"))
    return digest.hexdigest()[:16]


@dataclass(slots=True)
class _MutableSignature:
    normalized_message: str
    severity_counts: dict[Severity, int] = field(default_factory=dict)
    occurrences: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    sample_messages: list[str] = field(default_factory=list)
    affected_files: set[str] = field(default_factory=set)
    related_ips: set[str] = field(default_factory=set)

    def add(self, entry: LogEntry) -> None:
        self.occurrences += 1
        self.severity_counts[entry.severity] = self.severity_counts.get(entry.severity, 0) + 1
        if entry.timestamp is not None:
            if self.first_seen is None or entry.timestamp < self.first_seen:
                self.first_seen = entry.timestamp
            if self.last_seen is None or entry.timestamp > self.last_seen:
                self.last_seen = entry.timestamp
        if len(self.sample_messages) < DEFAULT_CONFIG.max_samples_per_signature:
            self.sample_messages.append(
                truncate_line(entry.message, DEFAULT_CONFIG.max_line_length)
            )
        self.affected_files.add(entry.file_name)
        self.related_ips.update(entry.ip_addresses)

    def dominant_severity(self) -> Severity:
        if not self.severity_counts:
            return Severity.UNKNOWN
        return max(self.severity_counts.items(), key=lambda item: item[1])[0]


class EventSignatureEngine:
    """Aggregates :class:`LogEntry` records into stable :class:`EventSignature` groups."""

    def __init__(self) -> None:
        self._signatures: dict[str, _MutableSignature] = {}

    def add_entry(self, entry: LogEntry) -> str | None:
        """Fold ``entry`` into the signature group for its normalized message.

        Returns the resulting signature id, or ``None`` if the entry had no
        usable message and was skipped.
        """
        if not entry.message.strip():
            return None
        normalized = normalize_message(entry.message)
        signature_id = compute_signature_id(normalized)
        bucket = self._signatures.setdefault(signature_id, _MutableSignature(normalized))
        bucket.add(entry)
        return signature_id

    def build(self) -> tuple[EventSignature, ...]:
        """Finalize all accumulated signatures into immutable, sorted records."""
        signatures = [
            EventSignature(
                signature_id=signature_id,
                normalized_message=bucket.normalized_message,
                occurrences=bucket.occurrences,
                severity=bucket.dominant_severity(),
                first_seen=bucket.first_seen,
                last_seen=bucket.last_seen,
                sample_messages=tuple(bucket.sample_messages),
                affected_files=tuple(sorted(bucket.affected_files)),
                related_ips=tuple(sorted(bucket.related_ips)),
            )
            for signature_id, bucket in self._signatures.items()
        ]
        return tuple(sorted(signatures, key=lambda sig: sig.occurrences, reverse=True))
