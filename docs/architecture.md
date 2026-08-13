# Architecture

## Overview

Hebron Log Analyzer is organized as a pipeline of small, single-responsibility components.
Each stage depends only on the models and interfaces of the stage before it, never on concrete
implementations — this is what lets new parsers, heuristics, or reporters be added without
touching existing code.

```
files on disk
    │
    ▼
Readers (readers/)            — stream raw text lines, one file at a time
    │
    ▼
Parser registry (parsers/)    — detect format, parse each line into a LogEntry
    │
    ▼
Analysis engine (analysis/)   — group signatures, classify IPs, compute statistics,
    │                            build a timeline, evaluate heuristics
    ▼
AnalysisSummary (models.py)   — one immutable, serializable result object
    │
    ▼
Reporters (reporting/)        — render the summary as console/HTML/JSON/CSV output
```

## Data flow diagram

```mermaid
flowchart TD
    A[Log files: .log/.txt/.json/.jsonl/.gz] --> B[Readers: TextLogReader / GzipLogReader]
    B --> C[ParserRegistry: format detection]
    C --> D[BaseLogParser implementations]
    D --> E[LogEntry stream]
    E --> F[EventSignatureEngine]
    E --> G[IP analysis + statistics]
    E --> H[Timeline builder]
    F --> I[HeuristicEngine]
    G --> I
    F --> J[AnalysisSummary]
    G --> J
    H --> J
    I --> J
    J --> K[ConsoleReporter]
    J --> L[HtmlReporter]
    J --> M[JsonReporter]
    J --> N[CsvReporter]
```

## Components and responsibilities

| Module | Responsibility |
|---|---|
| `readers/` | Stream lines from plain-text or gzip-compressed files without loading them fully into memory. |
| `parsers/` | Turn a single raw line into a typed `LogEntry`. `registry.py` scores a sample of lines per file against every registered parser and falls back to the generic text parser below a confidence threshold. |
| `analysis/severity.py` | Normalize the many spellings of log severity into a fixed `Severity` enum. |
| `analysis/ip_analysis.py` | Extract and classify IPv4/IPv6 addresses using only the standard library; provides the deterministic `IPAnonymizer`. |
| `analysis/event_signatures.py` | Normalize messages (replacing variable data with placeholders) and group equivalent entries into `EventSignature` records with a stable, hash-derived id. |
| `analysis/statistics.py` | Aggregate counts by severity, parser, source, file, and HTTP status/method. |
| `analysis/timeline.py` | Bucket timestamped entries into a readable timeline, picking minute/hour/day intervals automatically. |
| `analysis/heuristics.py` | Evaluate six fixed, transparent defensive rules against the parsed data. |
| `analysis/engine.py` | Orchestrates the above into one `AnalysisSummary`; the single entry point the CLI calls. |
| `reporting/` | Four independent reporters that all consume `AnalysisSummary` — never the parser or engine internals directly. |
| `cli.py` | Typer-based command surface: argument parsing, progress display, and translating domain exceptions into user-facing messages. |

## Key architectural decisions

- **Reporters depend only on `AnalysisSummary`.** This keeps report formats decoupled from
  how the data was produced, and makes it straightforward to add a fifth reporter (e.g. SARIF)
  without touching the analysis engine.
- **Parsers never raise on unparsable content.** They always return a `LogEntry` with
  `parsed_successfully=False`, so a single malformed line never aborts an entire file; it is
  simply counted and, if there's room, kept as a truncated sample.
- **Format detection is per-file, not per-line.** A small sample of leading lines is scored
  against each parser; the highest-confidence parser above a fixed threshold wins, otherwise
  the generic text parser is used for the whole file. This is deliberately simple: a file
  genuinely mixing multiple formats is treated as generic text rather than switching parsers
  mid-file.
- **Event signature normalization is conservative by design.** Only strong, unambiguous
  patterns (timestamps, IPs, UUIDs, durations, hex hashes, and a few keyword-anchored
  identifiers such as `for user X`) are replaced with placeholders before hashing. This avoids
  collapsing messages that are structurally different into the same signature.
- **Anonymization happens once, before analysis fan-out.** When `--anonymize` is set, IP
  statistics, event signatures, and heuristic findings are all rewritten from a single
  `IPAnonymizer` instance so the same alias is used everywhere.
- **Immutable models.** `LogEntry`, `EventSignature`, `IPStatistic`, `HeuristicFinding`, and
  `AnalysisSummary` are frozen dataclasses; once the engine produces a summary, no reporter can
  mutate it.

## Extension points

- **New log format**: implement `BaseLogParser` (see `parsers/base.py`), register it in
  `ParserRegistry.__init__`, and add a CLI `--format` choice in `cli.py`.
- **New heuristic rule**: add a method to `HeuristicEngine` (see `analysis/heuristics.py`),
  centralize any new threshold in `config.py`, and append the rule to `evaluate()`.
- **New reporter**: implement `BaseReporter.generate(summary, output_dir)` (see
  `reporting/base.py`) and wire it into the CLI's `--report` choices.

See [CONTRIBUTING.md](../CONTRIBUTING.md) for the step-by-step version of each of these.
