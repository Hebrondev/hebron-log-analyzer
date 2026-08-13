"""Console reporter: a readable, at-a-glance summary rendered with Rich.

Severity is always paired with a text label (never color alone), so the
report stays legible on light terminals, dark terminals, and when piped
through tools that strip color. All narrative text is resolved through
:mod:`hebron_log_analyzer.localization` using ``summary.language``.
"""

from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from hebron_log_analyzer.localization import severity_label, translate
from hebron_log_analyzer.models import AnalysisSummary, Language, Severity

_SEVERITY_STYLES: dict[Severity, str] = {
    Severity.TRACE: "dim",
    Severity.DEBUG: "dim",
    Severity.INFO: "cyan",
    Severity.NOTICE: "blue",
    Severity.WARNING: "yellow",
    Severity.ERROR: "red",
    Severity.CRITICAL: "bold red",
    Severity.ALERT: "bold red",
    Severity.EMERGENCY: "bold red",
    Severity.UNKNOWN: "grey58",
}


class ConsoleReporter:
    """Prints a structured, human-readable report to the terminal using Rich."""

    format_name = "console"

    def __init__(self, console: Console | None = None) -> None:
        self._console = console or Console()

    def render(self, summary: AnalysisSummary, written_paths: tuple[Path, ...] = ()) -> None:
        """Print the full console report, ending with a list of any exported files."""
        self._render_header(summary)
        self._render_parsing_quality(summary)
        self._render_severity_distribution(summary)
        self._render_top_events(summary)
        self._render_top_ips(summary)
        self._render_heuristic_findings(summary)
        self._render_warnings(summary)
        if written_paths:
            self._render_exported_paths(summary.language, written_paths)

    def _render_header(self, summary: AnalysisSummary) -> None:
        language = summary.language
        lines = [
            f"{translate('console.label.files_processed', language)}: {summary.files_processed}",
            f"{translate('console.label.bytes_processed', language)}: {summary.bytes_processed:,}",
            f"{translate('console.label.total_lines', language)}: {summary.total_lines:,}",
            f"{translate('console.label.processing_time', language)}: "
            f"{summary.processing_duration_seconds:.2f}s",
        ]
        if summary.anonymized:
            lines.append(translate("console.label.anonymization_enabled", language))
        self._console.print(
            Panel("\n".join(lines), title=translate("console.header.exec_summary", language))
        )

    def _render_parsing_quality(self, summary: AnalysisSummary) -> None:
        language = summary.language
        table = Table(title=translate("console.title.parsing_quality", language))
        table.add_column(translate("console.col.metric", language))
        table.add_column(translate("console.col.value", language), justify="right")
        table.add_row(translate("console.row.parsed_lines", language), f"{summary.parsed_lines:,}")
        table.add_row(
            translate("console.row.unparsed_lines", language), f"{summary.unparsed_lines:,}"
        )
        table.add_row(
            translate("console.row.success_rate", language), f"{summary.parse_success_rate:.1f}%"
        )
        for parser_name, count in summary.parser_counts:
            table.add_row(translate("console.row.via", language, parser=parser_name), f"{count:,}")
        self._console.print(table)

    def _render_severity_distribution(self, summary: AnalysisSummary) -> None:
        language = summary.language
        table = Table(title=translate("console.title.severity_distribution", language))
        table.add_column(translate("console.col.severity", language))
        table.add_column(translate("console.col.count", language), justify="right")
        for severity, count in summary.severity_counts:
            style = _SEVERITY_STYLES.get(severity, "")
            label = severity_label(severity, language)
            table.add_row(f"[{style}]{label}[/{style}]" if style else label, f"{count:,}")
        self._console.print(table)

    def _render_top_events(self, summary: AnalysisSummary) -> None:
        if not summary.top_events:
            return
        language = summary.language
        table = Table(title=translate("console.title.top_events", language))
        table.add_column(translate("console.col.occurrences", language), justify="right")
        table.add_column(translate("console.col.severity", language))
        table.add_column(translate("console.col.message", language))
        for event in summary.top_events:
            table.add_row(
                str(event.occurrences),
                severity_label(event.severity, language),
                event.normalized_message,
            )
        self._console.print(table)

    def _render_top_ips(self, summary: AnalysisSummary) -> None:
        if not summary.top_ips:
            return
        language = summary.language
        table = Table(title=translate("console.title.top_ips", language))
        table.add_column(translate("console.col.address", language))
        table.add_column(translate("console.col.classification", language))
        table.add_column(translate("console.col.occurrences", language), justify="right")
        for ip in summary.top_ips:
            table.add_row(ip.address, ip.classification.value, str(ip.occurrences))
        self._console.print(table)

    def _render_heuristic_findings(self, summary: AnalysisSummary) -> None:
        language = summary.language
        if not summary.heuristic_findings:
            self._console.print(f"[dim]{translate('console.no_findings', language)}[/dim]")
            return
        table = Table(title=translate("console.title.heuristic_findings", language))
        table.add_column(translate("console.col.rule", language))
        table.add_column(translate("console.col.severity", language))
        table.add_column(translate("console.col.evidence", language), justify="right")
        table.add_column(translate("console.col.related_ips", language))
        for finding in summary.heuristic_findings:
            style = _SEVERITY_STYLES.get(finding.severity, "")
            label = severity_label(finding.severity, language)
            severity_text = f"[{style}]{label}[/{style}]" if style else label
            table.add_row(
                finding.title,
                severity_text,
                str(finding.evidence_count),
                ", ".join(finding.related_ips) or "-",
            )
        self._console.print(table)
        self._console.print(f"[italic]{translate('console.methodology_note', language)}[/italic]")

    def _render_warnings(self, summary: AnalysisSummary) -> None:
        if not summary.warnings:
            return
        prefix = translate("console.warning_prefix", summary.language)
        for warning in summary.warnings:
            self._console.print(f"[yellow]{prefix}[/yellow] {warning}")

    def _render_exported_paths(self, language: Language, written_paths: tuple[Path, ...]) -> None:
        lines = "\n".join(f"- {path}" for path in written_paths)
        self._console.print(
            Panel(lines, title=translate("console.title.reports_written", language))
        )
