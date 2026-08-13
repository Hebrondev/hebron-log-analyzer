"""Orchestrates reading, parsing and analyzing one or more log files.

This is the single entry point used by the CLI: it wires together the
readers, parser registry, event signature engine, statistics, timeline
and heuristics into one immutable :class:`AnalysisSummary`.
"""

from __future__ import annotations

import itertools
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

from hebron_log_analyzer.analysis.event_signatures import EventSignatureEngine
from hebron_log_analyzer.analysis.heuristics import HeuristicEngine
from hebron_log_analyzer.analysis.ip_analysis import IPAnonymizer
from hebron_log_analyzer.analysis.statistics import (
    build_http_statistics,
    build_ip_statistics,
    count_by_file,
    count_by_parser,
    count_by_severity,
    count_by_source,
)
from hebron_log_analyzer.analysis.timeline import build_timeline
from hebron_log_analyzer.config import DEFAULT_CONFIG, AppConfig
from hebron_log_analyzer.exceptions import FileAccessError
from hebron_log_analyzer.models import (
    AnalysisOptions,
    AnalysisSummary,
    EventSignature,
    HeuristicFinding,
    IPStatistic,
    LogEntry,
    LogFormat,
)
from hebron_log_analyzer.parsers.registry import ParserRegistry
from hebron_log_analyzer.readers import build_reader_for_path
from hebron_log_analyzer.utils.sanitization import sanitize_for_display

SAMPLE_LINES_FOR_DETECTION = 25

ProgressCallback = Callable[[Path, int, int], None]


class AnalysisEngine:
    """Runs a full analysis pass over a set of discovered log files."""

    def __init__(
        self,
        config: AppConfig = DEFAULT_CONFIG,
        registry: ParserRegistry | None = None,
    ) -> None:
        self._config = config
        self._registry = registry or ParserRegistry()

    def analyze(
        self,
        files: list[Path],
        options: AnalysisOptions,
        *,
        progress_callback: ProgressCallback | None = None,
    ) -> AnalysisSummary:
        """Analyze ``files`` according to ``options`` and return the summary.

        If the user interrupts the run with Ctrl+C, processing stops
        cleanly and a partial summary covering the files processed so far
        is returned, with a warning noting the cancellation.
        """
        start_time = datetime.now(UTC)
        signature_engine = EventSignatureEngine()
        entries: list[LogEntry] = []
        entry_signature_ids: dict[tuple[str, int], str] = {}
        warnings: list[str] = []
        unparsed_samples: list[str] = []
        files_processed = 0
        bytes_processed = 0
        total_lines = 0
        parsed_lines = 0
        unparsed_lines = 0

        try:
            for file_path in files:
                try:
                    file_total, file_parsed, file_unparsed = self._process_file(
                        file_path,
                        options,
                        signature_engine,
                        entries,
                        entry_signature_ids,
                        unparsed_samples,
                        progress_callback,
                    )
                except FileAccessError as exc:
                    warnings.append(str(exc))
                    continue
                files_processed += 1
                bytes_processed += file_path.stat().st_size
                total_lines += file_total
                parsed_lines += file_parsed
                unparsed_lines += file_unparsed
        except KeyboardInterrupt:
            warnings.append(
                f"Analysis cancelled by user; showing partial results based on "
                f"{files_processed} of {len(files)} file(s) processed."
            )

        event_signatures = signature_engine.build()
        ip_statistics = build_ip_statistics(entries, entry_signature_ids)
        heuristic_engine = HeuristicEngine(self._config, language=options.language)
        heuristic_findings = heuristic_engine.evaluate(entries, event_signatures)
        http_statistics = build_http_statistics(entries)
        timeline, timeline_interval = build_timeline(entries)

        anonymized = False
        if options.anonymize:
            ip_statistics, event_signatures, heuristic_findings, unparsed_samples = _anonymize(
                ip_statistics, event_signatures, heuristic_findings, unparsed_samples
            )
            anonymized = True

        timestamps = [entry.timestamp for entry in entries if entry.timestamp is not None]
        events_without_timestamp = sum(1 for entry in entries if entry.timestamp is None)
        end_time = datetime.now(UTC)

        return AnalysisSummary(
            files_processed=files_processed,
            bytes_processed=bytes_processed,
            total_lines=total_lines,
            parsed_lines=parsed_lines,
            unparsed_lines=unparsed_lines,
            start_time=start_time,
            end_time=end_time,
            severity_counts=count_by_severity(entries),
            parser_counts=count_by_parser(entries),
            source_counts=count_by_source(entries),
            file_counts=count_by_file(entries),
            top_events=event_signatures[: options.top_n],
            top_ips=ip_statistics[: options.top_n],
            http_statistics=http_statistics,
            timeline=timeline,
            timeline_interval=timeline_interval,
            heuristic_findings=heuristic_findings,
            warnings=tuple(warnings),
            unparsed_samples=tuple(unparsed_samples),
            first_event_time=min(timestamps) if timestamps else None,
            last_event_time=max(timestamps) if timestamps else None,
            events_without_timestamp=events_without_timestamp,
            processing_duration_seconds=(end_time - start_time).total_seconds(),
            anonymized=anonymized,
            language=options.language,
        )

    def _process_file(
        self,
        file_path: Path,
        options: AnalysisOptions,
        signature_engine: EventSignatureEngine,
        entries: list[LogEntry],
        entry_signature_ids: dict[tuple[str, int], str],
        unparsed_samples: list[str],
        progress_callback: ProgressCallback | None,
    ) -> tuple[int, int, int]:
        reader = build_reader_for_path(file_path, encoding=options.encoding)
        line_iterator = reader.read_lines()

        sample_buffer = list(itertools.islice(line_iterator, SAMPLE_LINES_FOR_DETECTION))
        if options.forced_format is LogFormat.AUTO:
            detection = self._registry.detect(sample_buffer)
            parser = detection.parser
        else:
            parser = self._registry.get_parser(options.forced_format)

        total = 0
        parsed = 0
        unparsed = 0
        file_size = file_path.stat().st_size

        for raw_line in itertools.chain(sample_buffer, line_iterator):
            if options.max_lines is not None and total >= options.max_lines:
                break
            total += 1
            clean_line = sanitize_for_display(raw_line, self._config.max_line_length)
            entry = parser.parse_line(clean_line, file_name=file_path.name, line_number=total)
            if entry.parsed_successfully:
                parsed += 1
                entries.append(entry)
                signature_id = signature_engine.add_entry(entry)
                if signature_id is not None:
                    entry_signature_ids[(entry.file_name, entry.line_number)] = signature_id
            else:
                unparsed += 1
                if len(unparsed_samples) < self._config.max_unparsed_samples:
                    unparsed_samples.append(clean_line)

            if progress_callback is not None and total % 1000 == 0:
                progress_callback(file_path, total, file_size)

        if progress_callback is not None:
            progress_callback(file_path, total, file_size)

        return total, parsed, unparsed


def _anonymize(
    ip_statistics: tuple[IPStatistic, ...],
    event_signatures: tuple[EventSignature, ...],
    heuristic_findings: tuple[HeuristicFinding, ...],
    unparsed_samples: list[str],
) -> tuple[
    tuple[IPStatistic, ...],
    tuple[EventSignature, ...],
    tuple[HeuristicFinding, ...],
    list[str],
]:
    anonymizer = IPAnonymizer()
    epoch_end = datetime.max.replace(tzinfo=UTC)
    for stat in sorted(ip_statistics, key=lambda s: (s.first_seen or epoch_end, s.address)):
        anonymizer.anonymize(stat.address)

    new_ip_statistics = tuple(
        replace(stat, address=anonymizer.anonymize(stat.address)) for stat in ip_statistics
    )
    new_event_signatures = tuple(
        replace(
            signature,
            related_ips=tuple(anonymizer.anonymize(ip) for ip in signature.related_ips),
            sample_messages=tuple(
                anonymizer.anonymize_known_in_text(message) for message in signature.sample_messages
            ),
        )
        for signature in event_signatures
    )
    new_findings = tuple(
        replace(finding, related_ips=tuple(anonymizer.anonymize(ip) for ip in finding.related_ips))
        for finding in heuristic_findings
    )
    new_unparsed_samples = [
        anonymizer.anonymize_known_in_text(sample) for sample in unparsed_samples
    ]

    return new_ip_statistics, new_event_signatures, new_findings, new_unparsed_samples
