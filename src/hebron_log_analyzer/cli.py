"""Command-line interface for Hebron Log Analyzer, built with Typer."""

from __future__ import annotations

import sys
from dataclasses import replace
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from hebron_log_analyzer import __version__
from hebron_log_analyzer.analysis.engine import AnalysisEngine
from hebron_log_analyzer.config import DEFAULT_CONFIG
from hebron_log_analyzer.exceptions import HebronLogAnalyzerError
from hebron_log_analyzer.models import AnalysisOptions, LogFormat
from hebron_log_analyzer.parsers.registry import ParserRegistry
from hebron_log_analyzer.reporting import ConsoleReporter, CsvReporter, HtmlReporter, JsonReporter
from hebron_log_analyzer.utils.file_utils import discover_log_files, resolve_output_directory

app = typer.Typer(
    name="hla",
    help="Local-first log analysis for developers, IT support and defensive security.",
    no_args_is_help=True,
    add_completion=False,
)

console = Console()

_FORMAT_CHOICES: dict[str, LogFormat] = {
    "auto": LogFormat.AUTO,
    "json": LogFormat.JSON,
    "syslog": LogFormat.SYSLOG,
    "web": LogFormat.WEB_ACCESS,
    "generic": LogFormat.GENERIC,
}

_REPORT_BUILDERS = {
    "json": JsonReporter,
    "csv": CsvReporter,
    "html": HtmlReporter,
}


@app.command()
def analyze(
    path: Annotated[Path, typer.Argument(help="A log file or a directory containing log files.")],
    report: Annotated[
        list[str],
        typer.Option("--report", help="Report(s) to generate: console, html, json, csv."),
    ] = ["console"],  # noqa: B006
    output_dir: Annotated[
        Path,
        typer.Option("--output-dir", help="Directory where html/json/csv reports are written."),
    ] = Path("reports"),
    recursive: Annotated[
        bool,
        typer.Option("--recursive", help="Recurse into subdirectories when path is a directory."),
    ] = False,
    anonymize: Annotated[
        bool,
        typer.Option("--anonymize", help="Replace IP addresses with stable aliases in all output."),
    ] = False,
    log_format: Annotated[
        str,
        typer.Option(
            "--format",
            help="Force a format instead of auto-detecting: auto, json, syslog, web, generic.",
        ),
    ] = "auto",
    max_lines: Annotated[
        int | None,
        typer.Option("--max-lines", help="Stop reading each file after this many lines."),
    ] = None,
    encoding: Annotated[
        str, typer.Option("--encoding", help="Text encoding used to read log files.")
    ] = "utf-8",
    include: Annotated[
        list[str], typer.Option("--include", help="Only process files matching this glob pattern.")
    ] = [],  # noqa: B006
    exclude: Annotated[
        list[str], typer.Option("--exclude", help="Skip files matching this glob pattern.")
    ] = [],  # noqa: B006
    top: Annotated[
        int, typer.Option("--top", help="Number of top events/IPs to keep in the report.")
    ] = 10,
    sample_size: Annotated[
        int,
        typer.Option(
            "--sample-size", help="Maximum number of sample messages stored per event signature."
        ),
    ] = 5,
    debug: Annotated[
        bool, typer.Option("--debug", help="Show full tracebacks and internal details on error.")
    ] = False,
) -> None:
    """Analyze one or more log files and produce the requested reports."""
    try:
        _run_analyze(
            path=path,
            report_names=report,
            output_dir=output_dir,
            recursive=recursive,
            anonymize=anonymize,
            log_format=log_format,
            max_lines=max_lines,
            encoding=encoding,
            include=tuple(include),
            exclude=tuple(exclude),
            top=top,
            sample_size=sample_size,
            debug=debug,
        )
    except HebronLogAnalyzerError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        if debug:
            console.print_exception()
        raise typer.Exit(code=1) from None
    except Exception as exc:
        console.print(f"[red]Unexpected error:[/red] {exc}")
        console.print("[dim]Run with --debug for the full traceback.[/dim]")
        if debug:
            console.print_exception()
        raise typer.Exit(code=1) from None


def _run_analyze(
    *,
    path: Path,
    report_names: list[str],
    output_dir: Path,
    recursive: bool,
    anonymize: bool,
    log_format: str,
    max_lines: int | None,
    encoding: str,
    include: tuple[str, ...],
    exclude: tuple[str, ...],
    top: int,
    sample_size: int,
    debug: bool,
) -> None:
    if log_format not in _FORMAT_CHOICES:
        choices = ", ".join(sorted(_FORMAT_CHOICES))
        raise HebronLogAnalyzerError(
            f"Unsupported --format value '{log_format}'. Choose one of: {choices}"
        )

    unknown_reports = sorted(set(report_names) - {"console", *_REPORT_BUILDERS})
    if unknown_reports:
        raise HebronLogAnalyzerError(
            f"Unsupported --report value(s): {', '.join(unknown_reports)}. "
            f"Choose from: console, {', '.join(_REPORT_BUILDERS)}."
        )

    files = discover_log_files(
        path, recursive=recursive, include_patterns=include, exclude_patterns=exclude
    )
    if not files:
        raise HebronLogAnalyzerError("No supported log files were found in the selected path.")

    options = AnalysisOptions(
        forced_format=_FORMAT_CHOICES[log_format],
        recursive=recursive,
        anonymize=anonymize,
        max_lines=max_lines,
        encoding=encoding,
        include_patterns=include,
        exclude_patterns=exclude,
        top_n=top,
        sample_size=sample_size,
        debug=debug,
    )
    config = replace(DEFAULT_CONFIG, max_samples_per_signature=sample_size)
    engine = AnalysisEngine(config=config)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task_id = progress.add_task("Starting analysis...", total=None)

        def _on_progress(file_path: Path, lines: int, _size: int) -> None:
            progress.update(task_id, description=f"Processing {file_path.name}: {lines:,} lines")

        summary = engine.analyze(files, options, progress_callback=_on_progress)

    written_paths: tuple[Path, ...] = ()
    file_reports = [name for name in report_names if name != "console"]
    if file_reports:
        resolved_output_dir = resolve_output_directory(output_dir)
        for name in file_reports:
            reporter = _REPORT_BUILDERS[name]()
            written_paths += reporter.generate(summary, resolved_output_dir)

    if "console" in report_names:
        ConsoleReporter(console=console).render(summary, written_paths)
    elif written_paths:
        console.print("Reports written:")
        for written_path in written_paths:
            console.print(f"  - {written_path}")


@app.command()
def formats() -> None:
    """List the log formats supported by this version of Hebron Log Analyzer."""
    registry = ParserRegistry()
    table = Table(title="Supported Log Formats")
    table.add_column("Format ID")
    table.add_column("Parser")
    for format_id in registry.available_formats:
        parser = registry.get_parser(format_id)
        table.add_row(format_id.value, parser.display_name)
    console.print(table)


@app.command()
def version() -> None:
    """Show the installed Hebron Log Analyzer version."""
    console.print(f"hebron-log-analyzer {__version__}")


if __name__ == "__main__":
    sys.exit(app())
