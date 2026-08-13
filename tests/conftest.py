"""Shared pytest fixtures for unit and integration tests."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from hebron_log_analyzer.localization import (
    heuristic_description,
    heuristic_false_positive_note,
    heuristic_recommendation,
    heuristic_title,
)
from hebron_log_analyzer.models import (
    AnalysisSummary,
    EventSignature,
    HeuristicFinding,
    HttpStatistics,
    IPClassification,
    IPStatistic,
    Language,
    Severity,
    TimelineBucket,
)

_BASE_TIME = datetime(2024, 1, 1, tzinfo=UTC)
_RULE_ID = "repeated-auth-failures"


def build_sample_summary(language: Language) -> AnalysisSummary:
    """Build a small but representative :class:`AnalysisSummary` in ``language``."""
    event = EventSignature(
        signature_id="sig123",
        normalized_message="Failed login for user <VALUE> from <IP>",
        occurrences=3,
        severity=Severity.WARNING,
        first_seen=_BASE_TIME,
        last_seen=_BASE_TIME,
        sample_messages=("Failed login for user john from 10.0.0.9",),
        affected_files=("auth.log",),
        related_ips=("10.0.0.9",),
    )
    ip_stat = IPStatistic(
        address="10.0.0.9",
        classification=IPClassification.PRIVATE,
        occurrences=3,
        first_seen=_BASE_TIME,
        last_seen=_BASE_TIME,
        related_severities=(Severity.WARNING,),
        related_event_signatures=("sig123",),
    )
    finding = HeuristicFinding(
        rule_id=_RULE_ID,
        title=heuristic_title(_RULE_ID, language),
        description=heuristic_description(_RULE_ID, language),
        severity=Severity.WARNING,
        confidence="medium",
        evidence_count=3,
        related_ips=("10.0.0.9",),
        related_events=("sig123",),
        first_seen=_BASE_TIME,
        last_seen=_BASE_TIME,
        recommendation=heuristic_recommendation(_RULE_ID, language),
        false_positive_note=heuristic_false_positive_note(_RULE_ID, language),
    )
    http_stats = HttpStatistics(
        status_code_counts=((200, 5), (404, 1)),
        status_class_counts=(("2xx", 5), ("4xx", 1)),
        method_counts=(("GET", 6),),
    )
    return AnalysisSummary(
        files_processed=1,
        bytes_processed=1024,
        total_lines=10,
        parsed_lines=9,
        unparsed_lines=1,
        start_time=_BASE_TIME,
        end_time=_BASE_TIME,
        severity_counts=((Severity.WARNING, 3), (Severity.INFO, 6)),
        parser_counts=(("Syslog", 9),),
        source_counts=(("sshd", 3),),
        file_counts=(("auth.log", 9),),
        top_events=(event,),
        top_ips=(ip_stat,),
        http_statistics=http_stats,
        timeline=(TimelineBucket(bucket_start=_BASE_TIME, count=9),),
        timeline_interval="hour",
        heuristic_findings=(finding,),
        warnings=("Sample warning message",),
        unparsed_samples=("<script>alert(1)</script> unparsed line",),
        first_event_time=_BASE_TIME,
        last_event_time=_BASE_TIME,
        events_without_timestamp=0,
        processing_duration_seconds=0.42,
        anonymized=False,
        language=language,
    )


@pytest.fixture
def sample_summary() -> AnalysisSummary:
    """A representative Spanish-language (default) :class:`AnalysisSummary`."""
    return build_sample_summary(Language.ES)


@pytest.fixture
def sample_summary_en() -> AnalysisSummary:
    """The same representative :class:`AnalysisSummary`, in English."""
    return build_sample_summary(Language.EN)
