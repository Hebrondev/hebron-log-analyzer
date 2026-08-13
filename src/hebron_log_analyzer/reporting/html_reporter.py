"""HTML report reporter: a single, self-contained HTML file with no external resources.

All narrative text is resolved once here (via
:mod:`hebron_log_analyzer.localization`) into a flat ``texts`` dict passed to
the Jinja2 template, so the template itself never branches on language.

A small, fixed set of catalog entries intentionally contain safe inline HTML
markup (``<strong>``, ``<code>``) for visual emphasis; those are wrapped in
:class:`~markupsafe.Markup` here, and only here, since their content comes
exclusively from :mod:`hebron_log_analyzer.localization` (developer-authored
text), never from log content. Everything derived from the analyzed logs
(messages, samples, IP addresses, file names, warnings) continues to flow
through Jinja2's autoescaping untouched.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape
from markupsafe import Markup

from hebron_log_analyzer.exceptions import ReportGenerationError
from hebron_log_analyzer.localization import (
    confidence_label,
    limitations,
    marker_legend,
    severity_label,
    timeline_interval_label,
    translate,
)
from hebron_log_analyzer.models import AnalysisSummary, Language, Severity, TimelineBucket
from hebron_log_analyzer.reporting.base import SCHEMA_VERSION, BaseReporter
from hebron_log_analyzer.utils.datetime_utils import to_iso8601

# Minimum visible width (%) for a non-zero bar, so low-count severities/periods
# don't visually disappear next to a dominant one.
_MIN_VISIBLE_BAR_WIDTH = 3.0
_TIMELINE_COMPACT_THRESHOLD = 24

# Catalog keys whose value is developer-authored, safe inline HTML (never
# derived from log content) and must render, not display literal tags.
_SAFE_HTML_KEYS = frozenset(
    {
        "html.section.how_to_read.body",
        "html.section.methodology.body",
        "html.privacy.point_anonymize",
        "html.privacy.point_anonymized_active",
    }
)


class HtmlReporter(BaseReporter):
    """Renders the analysis summary as a single ``analysis.html`` file."""

    format_name = "html"

    def __init__(self) -> None:
        self._env = Environment(
            loader=PackageLoader("hebron_log_analyzer.reporting", "templates"),
            autoescape=select_autoescape(["html"]),
        )

    def generate(self, summary: AnalysisSummary, output_dir: Path) -> tuple[Path, ...]:
        template = self._env.get_template("report.html")
        context = _build_context(summary)
        rendered = template.render(**context)
        output_path = output_dir / "analysis.html"
        try:
            output_path.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            raise ReportGenerationError(
                f"The report could not be written to the selected output directory: {output_dir}"
            ) from exc
        return (output_path,)


def _build_context(summary: AnalysisSummary) -> dict[str, object]:
    language = summary.language
    severity_bars = _compute_severity_bars(summary)
    timeline_rows = _compute_timeline_rows(summary, language)
    severity_labels = {severity: severity_label(severity, language) for severity in Severity}
    confidence_labels = {
        level: confidence_label(level, language) for level in ("low", "medium", "high")
    }
    generated_at = to_iso8601(summary.end_time)
    return {
        "summary": summary,
        "lang_code": language.value,
        "severity_bars": severity_bars,
        "severity_labels": severity_labels,
        "confidence_labels": confidence_labels,
        "timeline_rows": timeline_rows,
        "timeline_compact": len(timeline_rows) > _TIMELINE_COMPACT_THRESHOLD,
        "marker_legend": marker_legend(language),
        "limitations": limitations(language),
        "texts": _build_texts(language),
        "badge_generated_text": translate("html.badge.generated", language, date=generated_at),
        "unparsed_summary_text": translate(
            "html.unparsed_samples.summary", language, count=len(summary.unparsed_samples)
        ),
        "timeline_bucketed_by_text": translate(
            "html.timeline.bucketed_by",
            language,
            interval=timeline_interval_label(summary.timeline_interval, language),
        ),
        "footer_text": translate("html.footer", language, schema_version=SCHEMA_VERSION),
    }


def _build_texts(language: Language) -> dict[str, str]:
    keys = (
        "html.doc.title",
        "html.tagline",
        "html.badge.anonymized",
        "html.section.what_is_this.title",
        "html.section.what_is_this.body",
        "html.section.exec_summary.title",
        "html.section.how_to_read.title",
        "html.section.how_to_read.body",
        "html.metric.files_processed",
        "html.metric.total_lines",
        "html.metric.parse_success_rate",
        "html.metric.bytes_processed",
        "html.metric.processing_time",
        "html.metric.heuristic_findings",
        "html.section.parsing_quality.title",
        "html.table.metric",
        "html.table.value",
        "html.row.parsed_lines",
        "html.row.unparsed_lines",
        "html.row.events_without_timestamp",
        "html.section.severity_distribution.title",
        "html.empty.no_severity",
        "html.section.timeline.title",
        "html.empty.no_timeline",
        "html.section.top_events.title",
        "html.table.occurrences",
        "html.table.severity",
        "html.table.normalized_message",
        "html.table.sample",
        "html.legend.markers.title",
        "html.legend.markers.intro",
        "html.empty.no_events",
        "html.section.top_ips.title",
        "html.table.address",
        "html.table.classification",
        "html.table.first_seen",
        "html.table.last_seen",
        "html.empty.no_ips",
        "html.section.http_stats.title",
        "html.table.status_code",
        "html.table.count",
        "html.label.by_class",
        "html.label.by_method",
        "html.empty.no_http",
        "html.section.heuristics.title",
        "html.notice.methodology",
        "html.table.rule",
        "html.table.confidence",
        "html.table.evidence",
        "html.table.related_ips",
        "html.table.recommendation",
        "html.empty.no_findings",
        "html.section.files.title",
        "html.table.file",
        "html.table.entries",
        "html.empty.no_files",
        "html.section.methodology.title",
        "html.section.methodology.body",
        "html.section.limitations.title",
        "html.section.privacy.title",
        "html.privacy.notice",
        "html.privacy.point_local",
        "html.privacy.point_anonymize",
        "html.privacy.point_other_data",
        "html.privacy.point_review",
        "html.privacy.point_anonymized_active",
        "html.privacy.samples_note",
    )
    resolved = {key: translate(key, language) for key in keys}
    # Restricted to the fixed, developer-authored keys in _SAFE_HTML_KEYS; never
    # applied to log-derived content (see the module docstring above).
    for key in _SAFE_HTML_KEYS:
        resolved[key] = Markup(resolved[key])  # nosec B704
    return resolved


def _compute_severity_bars(
    summary: AnalysisSummary,
) -> list[tuple[Severity, int, float, float]]:
    """Return (severity, count, percent_of_total, display_width) rows.

    ``percent_of_total`` is the true share of all severity-tagged events,
    always shown as text. ``display_width`` is clamped to a minimum so a
    low-count severity's bar never becomes visually invisible.
    """
    if not summary.severity_counts:
        return []
    total = sum(count for _, count in summary.severity_counts)
    if total == 0:
        return [(severity, count, 0.0, 0.0) for severity, count in summary.severity_counts]
    rows = []
    for severity, count in summary.severity_counts:
        percent = (count / total) * 100.0
        display_width = percent if percent == 0.0 else max(percent, _MIN_VISIBLE_BAR_WIDTH)
        rows.append((severity, count, percent, display_width))
    return rows


def _format_bucket_label(bucket_start: datetime, interval: str) -> str:
    if interval == "day":
        return bucket_start.strftime("%Y-%m-%d")
    return bucket_start.strftime("%Y-%m-%d %H:%M")


def _compute_timeline_rows(
    summary: AnalysisSummary, language: Language
) -> list[tuple[str, int, float, float, str]]:
    """Return (label, count, percent_of_total, display_width, title_attr) rows."""
    buckets: tuple[TimelineBucket, ...] = summary.timeline
    if not buckets:
        return []
    total = sum(bucket.count for bucket in buckets) or 1
    interval_label = timeline_interval_label(summary.timeline_interval, language)
    rows = []
    for bucket in buckets:
        label = _format_bucket_label(bucket.bucket_start, summary.timeline_interval)
        percent = (bucket.count / total) * 100.0
        display_width = percent if percent == 0.0 else max(percent, _MIN_VISIBLE_BAR_WIDTH)
        title_attr = f"{label} ({interval_label}): {bucket.count}"
        rows.append((label, bucket.count, percent, display_width, title_attr))
    return rows
