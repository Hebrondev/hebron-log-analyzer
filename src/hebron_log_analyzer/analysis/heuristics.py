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
from hebron_log_analyzer.models import EventSignature, HeuristicFinding, LogEntry, Severity

METHODOLOGY_NOTE = (
    "Heuristic findings are not proof of malicious activity and must be validated in context."
)

_AUTH_FAILURE_RE = re.compile(
    r"(?i)\b(failed login|failed password|authentication failed|invalid user|login failed)\b"
)


class HeuristicEngine:
    """Evaluates a fixed set of defensive heuristics over an analysis run's data."""

    def __init__(self, config: AppConfig) -> None:
        self._config = config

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
        return _build_finding(
            rule_id="repeated-auth-failures",
            title="Repeated authentication failures",
            description=(
                "Multiple authentication failure messages were observed from the same "
                "IP address within the analyzed period."
            ),
            severity=Severity.WARNING,
            evidence=evidence,
            related_ips=tuple(sorted(offending_ips.keys())),
            recommendation=(
                "Review authentication logs for these IPs and confirm whether the "
                "attempts are legitimate, automated, or potentially a brute-force pattern."
            ),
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
        return _build_finding(
            rule_id="http-5xx-spike",
            title="HTTP 5xx spike",
            description=(
                f"{len(server_errors)} of {total} HTTP responses ({len(server_errors) / total:.0%}) "
                "were server errors (5xx)."
            ),
            severity=Severity.ERROR,
            evidence=server_errors,
            related_ips=_unique_ips(server_errors),
            recommendation=(
                "Investigate application or infrastructure health during this period; "
                "a 5xx spike often indicates a backend failure or overload."
            ),
        )

    def _repeated_404_from_one_ip(self, entries: list[LogEntry]) -> HeuristicFinding | None:
        threshold = self._config.heuristics.repeated_404_min_occurrences
        not_found = [entry for entry in entries if entry.http_status == 404]
        by_ip = _group_by_first_ip(not_found)
        offending_ips = {ip: hits for ip, hits in by_ip.items() if len(hits) >= threshold}
        if not offending_ips:
            return None
        evidence = [entry for hits in offending_ips.values() for entry in hits]
        return _build_finding(
            rule_id="repeated-404-single-ip",
            title="Repeated HTTP 404 from one IP",
            description=(
                "A single IP address generated an unusually high number of HTTP 404 responses."
            ),
            severity=Severity.NOTICE,
            evidence=evidence,
            related_ips=tuple(sorted(offending_ips.keys())),
            recommendation=(
                "Consider whether this reflects broken links, a misconfigured client, "
                "or reconnaissance/scanning behavior, and validate against expected traffic."
            ),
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
        return _build_finding(
            rule_id="sensitive-path-probing",
            title="Sensitive path probing",
            description=(
                "Repeated requests were observed against paths commonly associated with "
                "configuration files, admin panels, or version control metadata."
            ),
            severity=Severity.WARNING,
            evidence=matches,
            related_ips=_unique_ips(matches),
            recommendation=(
                "Confirm whether these paths are expected in this environment and whether "
                "access to them should be restricted at the network or application layer."
            ),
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
        return HeuristicFinding(
            rule_id="critical-error-repetition",
            title="Critical error repetition",
            description=(
                "One or more error/critical event signatures repeated frequently, "
                "which may indicate a persistent operational issue."
            ),
            severity=Severity.CRITICAL,
            confidence="medium",
            evidence_count=evidence_count,
            related_ips=related_ips,
            related_events=related_events,
            first_seen=first_seen,
            last_seen=last_seen,
            recommendation=(
                "Investigate the root cause of the repeated error and confirm whether "
                "it requires immediate operational attention."
            ),
            false_positive_note=(
                "Repetition alone does not confirm severity impact; some systems log the "
                "same recoverable error repeatedly by design."
            ),
        )

    def _access_denied_repetition(self, entries: list[LogEntry]) -> HeuristicFinding | None:
        threshold = self._config.heuristics.access_denied_min_occurrences
        phrases = self._config.access_denied_phrases
        matches = [
            entry for entry in entries if any(phrase in entry.message.lower() for phrase in phrases)
        ]
        if len(matches) < threshold:
            return None
        return _build_finding(
            rule_id="access-denied-repetition",
            title="Access denied repetition",
            description=(
                "Multiple access-denied, forbidden, or unauthorized events were observed."
            ),
            severity=Severity.WARNING,
            evidence=matches,
            related_ips=_unique_ips(matches),
            recommendation=(
                "Review the affected resources and identities to confirm whether access "
                "controls are functioning as intended or being probed."
            ),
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


def _build_finding(
    *,
    rule_id: str,
    title: str,
    description: str,
    severity: Severity,
    evidence: list[LogEntry],
    related_ips: tuple[str, ...],
    recommendation: str,
) -> HeuristicFinding:
    timestamps = [entry.timestamp for entry in evidence if entry.timestamp is not None]
    return HeuristicFinding(
        rule_id=rule_id,
        title=title,
        description=description,
        severity=severity,
        confidence="medium",
        evidence_count=len(evidence),
        related_ips=related_ips,
        related_events=(),
        first_seen=min(timestamps) if timestamps else None,
        last_seen=max(timestamps) if timestamps else None,
        recommendation=recommendation,
        false_positive_note=(
            "This pattern may also result from legitimate automated clients, shared "
            "IP addresses (NAT/proxies), or expected retry behavior."
        ),
    )
