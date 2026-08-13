"""CSV report reporter: writes one focused CSV file per analysis section.

Column headers are localized via ``summary.language``; the underlying cell
values (severity, classification, rule_id, HTTP methods/status codes) stay
in their technical form so the CSV files remain consistent with the JSON
schema and easy to script against regardless of language.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

from hebron_log_analyzer.exceptions import ReportGenerationError
from hebron_log_analyzer.localization import translate
from hebron_log_analyzer.models import AnalysisSummary, Language
from hebron_log_analyzer.reporting.base import BaseReporter
from hebron_log_analyzer.utils.datetime_utils import to_iso8601


class CsvReporter(BaseReporter):
    """Renders the analysis summary as a set of separate, single-purpose CSV files."""

    format_name = "csv"

    def generate(self, summary: AnalysisSummary, output_dir: Path) -> tuple[Path, ...]:
        language = summary.language
        writers = (
            ("summary.csv", _summary_rows(summary, language)),
            ("severity_distribution.csv", _severity_rows(summary, language)),
            ("event_signatures.csv", _event_signature_rows(summary, language)),
            ("ip_statistics.csv", _ip_statistic_rows(summary, language)),
            ("heuristic_findings.csv", _heuristic_finding_rows(summary, language)),
            ("http_statistics.csv", _http_statistics_rows(summary, language)),
        )
        written: list[Path] = []
        for file_name, (header, rows) in writers:
            path = output_dir / file_name
            _write_csv(path, header, rows)
            written.append(path)
        return tuple(written)


def _write_csv(path: Path, header: list[str], rows: list[list[Any]]) -> None:
    try:
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(header)
            writer.writerows(rows)
    except OSError as exc:
        raise ReportGenerationError(
            f"The report could not be written to the selected output directory: {path.parent}"
        ) from exc


def _summary_rows(
    summary: AnalysisSummary, language: Language
) -> tuple[list[str], list[list[Any]]]:
    header = [translate("csv.summary.metric", language), translate("csv.summary.value", language)]
    rows: list[list[Any]] = [
        ["files_processed", summary.files_processed],
        ["bytes_processed", summary.bytes_processed],
        ["total_lines", summary.total_lines],
        ["parsed_lines", summary.parsed_lines],
        ["unparsed_lines", summary.unparsed_lines],
        ["parse_success_rate_percent", round(summary.parse_success_rate, 2)],
        ["start_time", to_iso8601(summary.start_time)],
        ["end_time", to_iso8601(summary.end_time)],
        ["processing_duration_seconds", round(summary.processing_duration_seconds, 3)],
        ["first_event_time", to_iso8601(summary.first_event_time)],
        ["last_event_time", to_iso8601(summary.last_event_time)],
        ["events_without_timestamp", summary.events_without_timestamp],
        ["timeline_interval", summary.timeline_interval],
        ["anonymized", summary.anonymized],
        ["language", summary.language.value],
    ]
    return header, rows


def _severity_rows(
    summary: AnalysisSummary, language: Language
) -> tuple[list[str], list[list[Any]]]:
    header = [
        translate("csv.severity.severity", language),
        translate("csv.severity.count", language),
    ]
    rows = [[severity.value, count] for severity, count in summary.severity_counts]
    return header, rows


def _event_signature_rows(
    summary: AnalysisSummary, language: Language
) -> tuple[list[str], list[list[Any]]]:
    header = [
        translate("csv.events.signature_id", language),
        translate("csv.events.normalized_message", language),
        translate("csv.events.occurrences", language),
        translate("csv.events.severity", language),
        translate("csv.events.first_seen", language),
        translate("csv.events.last_seen", language),
        translate("csv.events.affected_files", language),
        translate("csv.events.related_ips", language),
    ]
    rows = [
        [
            event.signature_id,
            event.normalized_message,
            event.occurrences,
            event.severity.value,
            to_iso8601(event.first_seen),
            to_iso8601(event.last_seen),
            "|".join(event.affected_files),
            "|".join(event.related_ips),
        ]
        for event in summary.top_events
    ]
    return header, rows


def _ip_statistic_rows(
    summary: AnalysisSummary, language: Language
) -> tuple[list[str], list[list[Any]]]:
    header = [
        translate("csv.ips.address", language),
        translate("csv.ips.classification", language),
        translate("csv.ips.occurrences", language),
        translate("csv.ips.first_seen", language),
        translate("csv.ips.last_seen", language),
        translate("csv.ips.related_severities", language),
        translate("csv.ips.related_event_signatures", language),
    ]
    rows = [
        [
            ip.address,
            ip.classification.value,
            ip.occurrences,
            to_iso8601(ip.first_seen),
            to_iso8601(ip.last_seen),
            "|".join(sev.value for sev in ip.related_severities),
            "|".join(ip.related_event_signatures),
        ]
        for ip in summary.top_ips
    ]
    return header, rows


def _heuristic_finding_rows(
    summary: AnalysisSummary, language: Language
) -> tuple[list[str], list[list[Any]]]:
    header = [
        translate("csv.heuristics.rule_id", language),
        translate("csv.heuristics.title", language),
        translate("csv.heuristics.severity", language),
        translate("csv.heuristics.confidence", language),
        translate("csv.heuristics.evidence_count", language),
        translate("csv.heuristics.related_ips", language),
        translate("csv.heuristics.related_events", language),
        translate("csv.heuristics.first_seen", language),
        translate("csv.heuristics.last_seen", language),
        translate("csv.heuristics.recommendation", language),
        translate("csv.heuristics.false_positive_note", language),
    ]
    rows = [
        [
            finding.rule_id,
            finding.title,
            finding.severity.value,
            finding.confidence,
            finding.evidence_count,
            "|".join(finding.related_ips),
            "|".join(finding.related_events),
            to_iso8601(finding.first_seen),
            to_iso8601(finding.last_seen),
            finding.recommendation,
            finding.false_positive_note,
        ]
        for finding in summary.heuristic_findings
    ]
    return header, rows


def _http_statistics_rows(
    summary: AnalysisSummary, language: Language
) -> tuple[list[str], list[list[Any]]]:
    header = [
        translate("csv.http.category", language),
        translate("csv.http.key", language),
        translate("csv.http.count", language),
    ]
    stats = summary.http_statistics
    rows: list[list[Any]] = []
    rows.extend(["status_code", status, count] for status, count in stats.status_code_counts)
    rows.extend(
        ["status_class", status_class, count] for status_class, count in stats.status_class_counts
    )
    rows.extend(["method", method, count] for method, count in stats.method_counts)
    return header, rows
