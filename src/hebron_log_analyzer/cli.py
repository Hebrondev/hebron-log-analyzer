"""Command-line interface for Hebron Log Analyzer, built with Typer.

Spanish is the default output language (``--language es``); English is
available via ``--language en``. Because Typer/Click resolve each option's
``help=`` text once, at import time, a lightweight pre-scan of ``sys.argv``
(:func:`_detect_help_language`) picks the language used for the static
``--help`` output; the actual parsed ``--language`` value (available once
Typer has run) drives every runtime message, report, and localized error.
"""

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
from hebron_log_analyzer.exceptions import (
    FileAccessError,
    HebronLogAnalyzerError,
    InvalidConfigurationError,
    UnsupportedFormatError,
)
from hebron_log_analyzer.localization import DEFAULT_LANGUAGE, localize_cli_error, translate
from hebron_log_analyzer.models import AnalysisOptions, Language, LogFormat
from hebron_log_analyzer.parsers.registry import ParserRegistry
from hebron_log_analyzer.reporting import ConsoleReporter, CsvReporter, HtmlReporter, JsonReporter
from hebron_log_analyzer.utils.file_utils import discover_log_files, resolve_output_directory

_LANGUAGE_CHOICES: dict[str, Language] = {"es": Language.ES, "en": Language.EN}


def _detect_help_language() -> Language:
    """Best-effort scan of ``sys.argv`` for ``--language`` used only to pick help text."""
    argv = sys.argv[1:]
    for index, arg in enumerate(argv):
        if arg.startswith("--language="):
            value = arg.split("=", 1)[1].strip().lower()
            return _LANGUAGE_CHOICES.get(value, DEFAULT_LANGUAGE)
        if arg == "--language" and index + 1 < len(argv):
            return _LANGUAGE_CHOICES.get(argv[index + 1].strip().lower(), DEFAULT_LANGUAGE)
    return DEFAULT_LANGUAGE


_HELP_LANGUAGE = _detect_help_language()

app = typer.Typer(
    name="hla",
    help=translate("cli.app.help", _HELP_LANGUAGE),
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


@app.command(help=translate("cli.analyze.help", _HELP_LANGUAGE))
def analyze(
    path: Annotated[
        Path,
        typer.Argument(help=translate("cli.analyze.arg.path", _HELP_LANGUAGE), readable=False),
    ],
    report: Annotated[
        list[str],
        typer.Option("--report", help=translate("cli.analyze.opt.report", _HELP_LANGUAGE)),
    ] = ["console"],  # noqa: B006
    output_dir: Annotated[
        Path,
        typer.Option("--output-dir", help=translate("cli.analyze.opt.output_dir", _HELP_LANGUAGE)),
    ] = Path("reports"),
    recursive: Annotated[
        bool,
        typer.Option("--recursive", help=translate("cli.analyze.opt.recursive", _HELP_LANGUAGE)),
    ] = False,
    anonymize: Annotated[
        bool,
        typer.Option("--anonymize", help=translate("cli.analyze.opt.anonymize", _HELP_LANGUAGE)),
    ] = False,
    log_format: Annotated[
        str,
        typer.Option("--format", help=translate("cli.analyze.opt.format", _HELP_LANGUAGE)),
    ] = "auto",
    max_lines: Annotated[
        int | None,
        typer.Option("--max-lines", help=translate("cli.analyze.opt.max_lines", _HELP_LANGUAGE)),
    ] = None,
    encoding: Annotated[
        str, typer.Option("--encoding", help=translate("cli.analyze.opt.encoding", _HELP_LANGUAGE))
    ] = "utf-8",
    include: Annotated[
        list[str],
        typer.Option("--include", help=translate("cli.analyze.opt.include", _HELP_LANGUAGE)),
    ] = [],  # noqa: B006
    exclude: Annotated[
        list[str],
        typer.Option("--exclude", help=translate("cli.analyze.opt.exclude", _HELP_LANGUAGE)),
    ] = [],  # noqa: B006
    top: Annotated[
        int, typer.Option("--top", help=translate("cli.analyze.opt.top", _HELP_LANGUAGE))
    ] = 10,
    sample_size: Annotated[
        int,
        typer.Option(
            "--sample-size", help=translate("cli.analyze.opt.sample_size", _HELP_LANGUAGE)
        ),
    ] = 5,
    debug: Annotated[
        bool, typer.Option("--debug", help=translate("cli.analyze.opt.debug", _HELP_LANGUAGE))
    ] = False,
    language: Annotated[
        str,
        typer.Option("--language", help=translate("cli.analyze.opt.language", _HELP_LANGUAGE)),
    ] = "es",
) -> None:
    """Analyze one or more log files and produce the requested reports."""
    display_language = _LANGUAGE_CHOICES.get(language.strip().lower(), DEFAULT_LANGUAGE)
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
            language=language,
        )
    except HebronLogAnalyzerError as exc:
        message = localize_cli_error(exc, display_language)
        console.print(f"[red]{translate('cli.error.prefix', display_language)}[/red] {message}")
        if debug:
            console.print_exception()
        raise typer.Exit(code=1) from None
    except Exception:
        console.print(
            f"[red]{translate('cli.error.prefix', display_language)}[/red] "
            f"{translate('cli.error.unexpected', display_language)}"
        )
        console.print(f"[dim]{translate('cli.error.debug_hint', display_language)}[/dim]")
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
    language: str,
) -> None:
    normalized_language = language.strip().lower()
    if normalized_language not in _LANGUAGE_CHOICES:
        raise InvalidConfigurationError(
            f"Unsupported --language value: {language}",
            localization_key="cli.error.invalid_language",
            localization_context={"value": language},
        )
    lang = _LANGUAGE_CHOICES[normalized_language]

    if log_format not in _FORMAT_CHOICES:
        choices = ", ".join(sorted(_FORMAT_CHOICES))
        raise InvalidConfigurationError(
            f"Unsupported --format value: {log_format}",
            localization_key="cli.error.invalid_format",
            localization_context={"value": log_format, "choices": choices},
        )

    unknown_reports = sorted(set(report_names) - {"console", *_REPORT_BUILDERS})
    if unknown_reports:
        values = ", ".join(unknown_reports)
        choices = ", ".join(["console", *_REPORT_BUILDERS])
        raise InvalidConfigurationError(
            f"Unsupported --report value(s): {values}",
            localization_key="cli.error.invalid_report",
            localization_context={"values": values, "choices": choices},
        )

    files = discover_log_files(
        path, recursive=recursive, include_patterns=include, exclude_patterns=exclude
    )
    if not files:
        raise UnsupportedFormatError(
            "No compatible log files were found in the selected path.",
            localization_key="cli.error.no_compatible_logs",
        )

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
        language=lang,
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
        task_id = progress.add_task(translate("cli.progress.starting", lang), total=None)

        def _on_progress(file_path: Path, lines: int, _size: int) -> None:
            progress.update(
                task_id,
                description=translate(
                    "cli.progress.processing", lang, file=file_path.name, lines=f"{lines:,}"
                ),
            )

        summary = engine.analyze(files, options, progress_callback=_on_progress)

    file_errors = [
        warning
        for warning in summary.warnings
        if not warning.startswith("Analysis cancelled by user")
    ]
    if summary.files_processed == 0 and len(file_errors) == len(files):
        raise FileAccessError(file_errors[0])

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
        console.print(translate("cli.reports_written_header", lang))
        for written_path in written_paths:
            console.print(f"  - {written_path}")


@app.command(help=translate("cli.formats.help", _HELP_LANGUAGE))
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


@app.command(help=translate("cli.version.help", _HELP_LANGUAGE))
def version() -> None:
    """Show the installed Hebron Log Analyzer version."""
    console.print(f"hebron-log-analyzer {__version__}")


if __name__ == "__main__":
    sys.exit(app())
