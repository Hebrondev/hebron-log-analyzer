"""JSON report reporter: a stable, machine-consumable representation of the summary."""

from __future__ import annotations

import json
from enum import Enum
from pathlib import Path
from typing import Any

from hebron_log_analyzer.exceptions import ReportGenerationError
from hebron_log_analyzer.models import AnalysisSummary
from hebron_log_analyzer.reporting.base import SCHEMA_VERSION, BaseReporter
from hebron_log_analyzer.utils.datetime_utils import to_iso8601


class JsonReporter(BaseReporter):
    """Renders the analysis summary as a single ``analysis.json`` file."""

    format_name = "json"

    def __init__(self, *, pretty: bool = True) -> None:
        self._pretty = pretty

    def generate(self, summary: AnalysisSummary, output_dir: Path) -> tuple[Path, ...]:
        payload = build_json_payload(summary)
        output_path = output_dir / "analysis.json"
        indent = 2 if self._pretty else None
        try:
            with output_path.open("w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=indent, ensure_ascii=False, sort_keys=False)
        except OSError as exc:
            raise ReportGenerationError(
                f"The report could not be written to the selected output directory: {output_dir}"
            ) from exc
        return (output_path,)


def build_json_payload(summary: AnalysisSummary) -> dict[str, Any]:
    """Build the full, JSON-serializable payload for ``summary``."""
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_by": "hebron-log-analyzer",
        "language": summary.language.value,
        "anonymized": summary.anonymized,
        "summary": {
            "files_processed": summary.files_processed,
            "bytes_processed": summary.bytes_processed,
            "total_lines": summary.total_lines,
            "parsed_lines": summary.parsed_lines,
            "unparsed_lines": summary.unparsed_lines,
            "parse_success_rate": round(summary.parse_success_rate, 2),
            "start_time": to_iso8601(summary.start_time),
            "end_time": to_iso8601(summary.end_time),
            "processing_duration_seconds": round(summary.processing_duration_seconds, 3),
            "first_event_time": to_iso8601(summary.first_event_time),
            "last_event_time": to_iso8601(summary.last_event_time),
            "events_without_timestamp": summary.events_without_timestamp,
            "timeline_interval": summary.timeline_interval,
        },
        "severity_counts": _pair_list(summary.severity_counts),
        "parser_counts": _pair_list(summary.parser_counts),
        "source_counts": _pair_list(summary.source_counts),
        "file_counts": _pair_list(summary.file_counts),
        "http_statistics": {
            "status_code_counts": _pair_list(summary.http_statistics.status_code_counts),
            "status_class_counts": _pair_list(summary.http_statistics.status_class_counts),
            "method_counts": _pair_list(summary.http_statistics.method_counts),
        },
        "timeline": [
            {"bucket_start": to_iso8601(bucket.bucket_start), "count": bucket.count}
            for bucket in summary.timeline
        ],
        "top_events": [
            {
                "signature_id": event.signature_id,
                "normalized_message": event.normalized_message,
                "occurrences": event.occurrences,
                "severity": _enum_value(event.severity),
                "first_seen": to_iso8601(event.first_seen),
                "last_seen": to_iso8601(event.last_seen),
                "sample_messages": list(event.sample_messages),
                "affected_files": list(event.affected_files),
                "related_ips": list(event.related_ips),
            }
            for event in summary.top_events
        ],
        "top_ips": [
            {
                "address": ip.address,
                "classification": _enum_value(ip.classification),
                "occurrences": ip.occurrences,
                "first_seen": to_iso8601(ip.first_seen),
                "last_seen": to_iso8601(ip.last_seen),
                "related_severities": [_enum_value(sev) for sev in ip.related_severities],
                "related_event_signatures": list(ip.related_event_signatures),
            }
            for ip in summary.top_ips
        ],
        "heuristic_findings": [
            {
                "rule_id": finding.rule_id,
                "title": finding.title,
                "description": finding.description,
                "severity": _enum_value(finding.severity),
                "confidence": finding.confidence,
                "evidence_count": finding.evidence_count,
                "related_ips": list(finding.related_ips),
                "related_events": list(finding.related_events),
                "first_seen": to_iso8601(finding.first_seen),
                "last_seen": to_iso8601(finding.last_seen),
                "recommendation": finding.recommendation,
                "false_positive_note": finding.false_positive_note,
            }
            for finding in summary.heuristic_findings
        ],
        "warnings": list(summary.warnings),
        "unparsed_samples": list(summary.unparsed_samples),
    }


def _pair_list(pairs: tuple[tuple[Any, int], ...]) -> list[dict[str, Any]]:
    return [{"key": _enum_value(key), "count": count} for key, count in pairs]


def _enum_value(value: Any) -> Any:
    return value.value if isinstance(value, Enum) else value
