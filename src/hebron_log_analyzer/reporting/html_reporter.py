"""HTML report reporter: a single, self-contained HTML file with no external resources."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from hebron_log_analyzer.exceptions import ReportGenerationError
from hebron_log_analyzer.models import AnalysisSummary, Severity
from hebron_log_analyzer.reporting.base import SCHEMA_VERSION, BaseReporter
from hebron_log_analyzer.utils.datetime_utils import to_iso8601

_TIMELINE_SVG_WIDTH = 760
_TIMELINE_MAX_BAR_HEIGHT = 120
_TIMELINE_BAR_GAP = 2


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
    severity_bar_widths = _compute_severity_bar_widths(summary)
    timeline_bars, timeline_bar_width = _compute_timeline_bars(summary)
    return {
        "summary": summary,
        "schema_version": SCHEMA_VERSION,
        "generated_at": to_iso8601(summary.end_time),
        "severity_bar_widths": severity_bar_widths,
        "timeline_bars": timeline_bars,
        "timeline_bar_width": timeline_bar_width,
        "timeline_svg_width": _TIMELINE_SVG_WIDTH,
    }


def _compute_severity_bar_widths(summary: AnalysisSummary) -> dict[Severity, float]:
    if not summary.severity_counts:
        return {}
    max_count = max(count for _, count in summary.severity_counts)
    if max_count == 0:
        return {severity: 0.0 for severity, _ in summary.severity_counts}
    return {severity: (count / max_count) * 100.0 for severity, count in summary.severity_counts}


def _compute_timeline_bars(
    summary: AnalysisSummary,
) -> tuple[list[tuple[float, float, str]], float]:
    buckets = summary.timeline
    if not buckets:
        return [], 0.0
    max_count = max(bucket.count for bucket in buckets) or 1
    bar_width = (_TIMELINE_SVG_WIDTH / len(buckets)) - _TIMELINE_BAR_GAP
    bar_width = max(bar_width, 1.0)
    bars = []
    for index, bucket in enumerate(buckets):
        x = index * (_TIMELINE_SVG_WIDTH / len(buckets))
        height = (bucket.count / max_count) * _TIMELINE_MAX_BAR_HEIGHT
        label = f"{bucket.bucket_start.isoformat()}: {bucket.count} event(s)"
        bars.append((x, height, label))
    return bars, bar_width
