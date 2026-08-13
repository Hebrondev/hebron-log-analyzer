"""Console reporter: a readable, at-a-glance summary rendered with Rich.

Severity is always paired with a text label (never color alone), so the
report stays legible on light terminals, dark terminals, and when piped
through tools that strip color.
"""

from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from hebron_log_analyzer.models import AnalysisSummary, Severity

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

METHODOLOGY_NOTE = (
    "Heuristic findings are not proof of malicious activity and must be validated in context."
)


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
            self._render_exported_paths(written_paths)

    def _render_header(self, summary: AnalysisSummary) -> None:
        lines = [
            f"Files processed: {summary.files_processed}",
            f"Bytes processed: {summary.bytes_processed:,}",
            f"Total lines: {summary.total_lines:,}",
            f"Processing time: {summary.processing_duration_seconds:.2f}s",
        ]
        if summary.anonymized:
            lines.append("IP anonymization: enabled")
        self._console.print(
            Panel("\n".join(lines), title="Hebron Log Analyzer — Executive Summary")
        )

    def _render_parsing_quality(self, summary: AnalysisSummary) -> None:
        table = Table(title="Parsing Quality")
        table.add_column("Metric")
        table.add_column("Value", justify="right")
        table.add_row("Parsed lines", f"{summary.parsed_lines:,}")
        table.add_row("Unparsed lines", f"{summary.unparsed_lines:,}")
        table.add_row("Success rate", f"{summary.parse_success_rate:.1f}%")
        for parser_name, count in summary.parser_counts:
            table.add_row(f"  via {parser_name}", f"{count:,}")
        self._console.print(table)

    def _render_severity_distribution(self, summary: AnalysisSummary) -> None:
        table = Table(title="Severity Distribution")
        table.add_column("Severity")
        table.add_column("Count", justify="right")
        for severity, count in summary.severity_counts:
            style = _SEVERITY_STYLES.get(severity, "")
            table.add_row(
                f"[{style}]{severity.value}[/{style}]" if style else severity.value, f"{count:,}"
            )
        self._console.print(table)

    def _render_top_events(self, summary: AnalysisSummary) -> None:
        if not summary.top_events:
            return
        table = Table(title="Top Event Signatures")
        table.add_column("Occurrences", justify="right")
        table.add_column("Severity")
        table.add_column("Message")
        for event in summary.top_events:
            table.add_row(str(event.occurrences), event.severity.value, event.normalized_message)
        self._console.print(table)

    def _render_top_ips(self, summary: AnalysisSummary) -> None:
        if not summary.top_ips:
            return
        table = Table(title="Top IP Addresses")
        table.add_column("Address")
        table.add_column("Classification")
        table.add_column("Occurrences", justify="right")
        for ip in summary.top_ips:
            table.add_row(ip.address, ip.classification.value, str(ip.occurrences))
        self._console.print(table)

    def _render_heuristic_findings(self, summary: AnalysisSummary) -> None:
        if not summary.heuristic_findings:
            self._console.print("[dim]No heuristic findings for this run.[/dim]")
            return
        table = Table(title="Heuristic Findings (requires validation)")
        table.add_column("Rule")
        table.add_column("Severity")
        table.add_column("Evidence", justify="right")
        table.add_column("Related IPs")
        for finding in summary.heuristic_findings:
            style = _SEVERITY_STYLES.get(finding.severity, "")
            severity_text = (
                f"[{style}]{finding.severity.value}[/{style}]" if style else finding.severity.value
            )
            table.add_row(
                finding.title,
                severity_text,
                str(finding.evidence_count),
                ", ".join(finding.related_ips) or "-",
            )
        self._console.print(table)
        self._console.print(f"[italic]{METHODOLOGY_NOTE}[/italic]")

    def _render_warnings(self, summary: AnalysisSummary) -> None:
        if not summary.warnings:
            return
        for warning in summary.warnings:
            self._console.print(f"[yellow]Warning:[/yellow] {warning}")

    def _render_exported_paths(self, written_paths: tuple[Path, ...]) -> None:
        lines = "\n".join(f"- {path}" for path in written_paths)
        self._console.print(Panel(lines, title="Reports written"))
