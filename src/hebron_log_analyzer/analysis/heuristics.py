"""Transparent, conservative heuristic rules for defensive log review.

Every rule here produces a :class:`HeuristicFinding`, never a claim of
confirmed malicious activity. Findings are leads for a human analyst to
validate, not verdicts. Thresholds are centralized in
:mod:`hebron_log_analyzer.config` so behavior stays predictable and easy
to tune.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import datetime

from hebron_log_analyzer.config import AppConfig
from hebron_log_analyzer.localization import (
    heuristic_description,
    heuristic_false_positive_note,
    heuristic_recommendation,
    heuristic_title,
)
from hebron_log_analyzer.models import (
    EventSignature,
    HeuristicFinding,
    Language,
    LogEntry,
    Severity,
)

_AUTH_FAILURE_RE = re.compile(
    r"(?i)\b(failed login|failed password|authentication failed|invalid user|login failed)\b"
)


class HeuristicEngine:
    """Evaluates a fixed set of defensive heuristics over an analysis run's data."""

    def __init__(self, config: AppConfig, language: Language = Language.ES) -> None:
        self._config = config
        self._language = language

    def evaluate(
        self,
        entries: list[LogEntry],
        event_signatures: tuple[EventSignature, ...],
    ) -> tuple[HeuristicFinding, ...]:
        """Run every heuristic rule and return the findings that fired."""
        findings = [
            self._repeated_auth_failures(entries),
            self._http_5xx_spike(entries),
            self._repeated_404_from_one_ip(entries),
            self._sensitive_path_probing(entries),
            self._critical_error_repetition(event_signatures),
            self._access_denied_repetition(entries),
        ]
        return tuple(finding for finding in findings if finding is not None)

    def _repeated_auth_failures(self, entries: list[LogEntry]) -> HeuristicFinding | None:
        threshold = self._config.heuristics.auth_failure_min_occurrences
        matches = [entry for entry in entries if _AUTH_FAILURE_RE.search(entry.message)]
        by_ip = _group_by_first_ip(matches)
        offending_ips = {ip: hits for ip, hits in by_ip.items() if len(hits) >= threshold}
        if not offending_ips:
            return None
        evidence = [entry for hits in offending_ips.values() for entry in hits]
        return self._build_finding(
            rule_id="repeated-auth-failures",
            severity=Severity.WARNING,
            evidence=evidence,
            related_ips=tuple(sorted(offending_ips.keys())),
        )

    def _http_5xx_spike(self, entries: list[LogEntry]) -> HeuristicFinding | None:
        http_entries = [entry for entry in entries if entry.http_status is not None]
        if not http_entries:
            return None
        total = len(http_entries)
        server_errors = [
            entry
            for entry in http_entries
            if entry.http_status is not None and entry.http_status >= 500
        ]
        threshold = self._config.heuristics.http_5xx_spike_min_occurrences
        ratio_threshold = self._config.heuristics.http_5xx_spike_ratio
        if len(server_errors) < threshold or (len(server_errors) / total) < ratio_threshold:
            return None
        return self._build_finding(
            rule_id="http-5xx-spike",
            severity=Severity.ERROR,
            evidence=server_errors,
            related_ips=_unique_ips(server_errors),
            description_kwargs={
                "server_errors": len(server_errors),
                "total": total,
                "ratio": f"{len(server_errors) / total:.0%}",
            },
        )

    def _repeated_404_from_one_ip(self, entries: list[LogEntry]) -> HeuristicFinding | None:
        threshold = self._config.heuristics.repeated_404_min_occurrences
        not_found = [entry for entry in entries if entry.http_status == 404]
        by_ip = _group_by_first_ip(not_found)
        offending_ips = {ip: hits for ip, hits in by_ip.items() if len(hits) >= threshold}
        if not offending_ips:
            return None
        evidence = [entry for hits in offending_ips.values() for entry in hits]
        return self._build_finding(
            rule_id="repeated-404-single-ip",
            severity=Severity.NOTICE,
            evidence=evidence,
            related_ips=tuple(sorted(offending_ips.keys())),
        )

    def _sensitive_path_probing(self, entries: list[LogEntry]) -> HeuristicFinding | None:
        threshold = self._config.heuristics.sensitive_path_min_occurrences
        matches = [
            entry
            for entry in entries
            if entry.http_path is not None
            and any(entry.http_path.startswith(prefix) for prefix in self._config.sensitive_paths)
        ]
        if len(matches) < threshold:
            return None
        return self._build_finding(
            rule_id="sensitive-path-probing",
            severity=Severity.WARNING,
            evidence=matches,
            related_ips=_unique_ips(matches),
        )

    def _critical_error_repetition(
        self, event_signatures: tuple[EventSignature, ...]
    ) -> HeuristicFinding | None:
        threshold = self._config.heuristics.critical_repetition_min_occurrences
        offending = [
            signature
            for signature in event_signatures
            if signature.severity in (Severity.CRITICAL, Severity.ERROR)
            and signature.occurrences >= threshold
        ]
        if not offending:
            return None
        evidence_count = sum(signature.occurrences for signature in offending)
        related_ips = tuple(sorted({ip for sig in offending for ip in sig.related_ips}))
        related_events = tuple(signature.signature_id for signature in offending)
        first_seen = _min_optional(sig.first_seen for sig in offending)
        last_seen = _max_optional(sig.last_seen for sig in offending)
        rule_id = "critical-error-repetition"
        return HeuristicFinding(
            rule_id=rule_id,
            title=heuristic_title(rule_id, self._language),
            description=heuristic_description(rule_id, self._language),
            severity=Severity.CRITICAL,
            confidence="medium",
            evidence_count=evidence_count,
            related_ips=related_ips,
            related_events=related_events,
            first_seen=first_seen,
            last_seen=last_seen,
            recommendation=heuristic_recommendation(rule_id, self._language),
            false_positive_note=heuristic_false_positive_note(rule_id, self._language),
        )

    def _access_denied_repetition(self, entries: list[LogEntry]) -> HeuristicFinding | None:
        threshold = self._config.heuristics.access_denied_min_occurrences
        phrases = self._config.access_denied_phrases
        matches = [
            entry for entry in entries if any(phrase in entry.message.lower() for phrase in phrases)
        ]
        if len(matches) < threshold:
            return None
        return self._build_finding(
            rule_id="access-denied-repetition",
            severity=Severity.WARNING,
            evidence=matches,
            related_ips=_unique_ips(matches),
        )

    def _build_finding(
        self,
        *,
        rule_id: str,
        severity: Severity,
        evidence: list[LogEntry],
        related_ips: tuple[str, ...],
        description_kwargs: dict[str, object] | None = None,
    ) -> HeuristicFinding:
        timestamps = [entry.timestamp for entry in evidence if entry.timestamp is not None]
        return HeuristicFinding(
            rule_id=rule_id,
            title=heuristic_title(rule_id, self._language),
            description=heuristic_description(
                rule_id, self._language, **(description_kwargs or {})
            ),
            severity=severity,
            confidence="medium",
            evidence_count=len(evidence),
            related_ips=related_ips,
            related_events=(),
            first_seen=min(timestamps) if timestamps else None,
            last_seen=max(timestamps) if timestamps else None,
            recommendation=heuristic_recommendation(rule_id, self._language),
            false_positive_note=heuristic_false_positive_note(rule_id, self._language),
        )


def _group_by_first_ip(entries: list[LogEntry]) -> dict[str, list[LogEntry]]:
    grouped: dict[str, list[LogEntry]] = defaultdict(list)
    for entry in entries:
        if entry.ip_addresses:
            grouped[entry.ip_addresses[0]].append(entry)
    return grouped


def _unique_ips(entries: list[LogEntry]) -> tuple[str, ...]:
    counter: Counter[str] = Counter()
    for entry in entries:
        counter.update(entry.ip_addresses)
    return tuple(sorted(counter.keys()))


def _min_optional(values: Iterable[datetime | None]) -> datetime | None:
    candidates = [value for value in values if value is not None]
    return min(candidates) if candidates else None


def _max_optional(values: Iterable[datetime | None]) -> datetime | None:
    candidates = [value for value in values if value is not None]
    return max(candidates) if candidates else None
