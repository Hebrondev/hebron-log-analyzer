# Hebron Log Analyzer

**Local-first log analysis for developers, IT support and defensive security.**

[![CI](https://github.com/Hebrondev/hebron-log-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/Hebrondev/hebron-log-analyzer/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)
![License](https://img.shields.io/badge/license-MIT-green)

> Only analyze log files you own or are authorized to review.

*[Version en español disponible aquí: README.es.md](README.es.md)*

---

## Status

**0.1.0 — initial MVP.** The core pipeline (parsing, analysis, heuristics, reporting) is
complete, tested, and usable day to day. The CLI surface and report schema may still evolve
before a 1.0 release. See [docs/roadmap.md](docs/roadmap.md) for what's planned next.

## The problem

Reviewing logs during an incident, a support ticket, or a routine security check usually means
either grepping through raw text by hand or shipping sensitive data to a third-party SaaS
platform. Hebron Log Analyzer is a small, local CLI that sits in between: it parses common log
formats, groups repeated events, extracts and classifies IP addresses, surfaces a handful of
transparent heuristic findings, and produces a report — all without a network connection,
a database, or an account.

## Features

- **Multi-format parsing** with automatic format detection: JSON Lines, syslog, Apache/Nginx
  combined access logs, and a best-effort generic text parser as a fallback.
- **Event signature grouping**: equivalent messages ("Failed login for user X from Y") are
  grouped together even when the variable parts differ, so repeated noise doesn't bury the
  signal.
- **IP address analysis**: extraction, RFC-based classification (public/private/loopback/
  link-local/multicast/reserved), and per-address statistics — no GeoIP, no external lookups.
- **Deterministic anonymization** (`--anonymize`): replace real IP addresses with stable
  aliases (`IP-001`, `IP-002`, ...) consistently across every report.
- **Transparent heuristic findings**: six defensive rules (repeated auth failures, HTTP 5xx
  spikes, repeated 404s from one IP, sensitive path probing, critical error repetition, access
  denied repetition) — always framed as leads to validate, never as confirmed incidents.
- **Four independent reporters**: a Rich-powered console summary, a single self-contained HTML
  report, a stable JSON schema, and a set of focused CSV files.
- **Streaming, line-by-line processing** — files are never loaded fully into memory, and
  `.gz` archives are read directly without decompressing to disk.
- **100% local.** No network calls, no telemetry, no accounts.

## Language

Spanish is the default output language for everything user-facing — CLI help, messages, the
console report, HTML, CSV headers, and heuristic finding text. Pass `--language en` to get the
same output in English (as shown below). Technical values (JSON severity, IP classification,
`rule_id`, HTTP methods/status, report file names) always stay in their technical form
regardless of language, so scripts and the JSON schema aren't affected. The JSON payload also
includes a `"language"` field. A full Spanish walkthrough lives in
[docs/guia-de-usuario.md](docs/guia-de-usuario.md) (Spanish only, aimed at newcomers).

## Example output

```
$ hla analyze examples/logs/application.log --language en

╭─────────────────── Hebron Log Analyzer — Executive Summary ───────────────────╮
│ Files processed: 1                                                            │
│ Bytes processed: 2,893                                                        │
│ Total lines: 35                                                               │
│ Processing time: 0.02s                                                        │
╰─────────────────────────────────────────────────────────────────────────────╯
                       Parsing Quality
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━┓
┃ Metric                    ┃ Value ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━┩
│ Parsed lines               │    35 │
│ Unparsed lines              │     0 │
│ Success rate               │ 100.0%│
└────────────────────────────┴───────┘
...
Heuristic findings are not proof of malicious activity and must be validated in context.
```

## Supported formats

| Format ID | Description                                        |
|-----------|-----------------------------------------------------|
| `json`    | JSON Lines (one JSON object per line)                |
| `syslog`  | BSD-style syslog (RFC 3164), with or without `<PRI>`  |
| `web`     | Apache/Nginx access logs in "combined" format         |
| `generic` | Best-effort fallback for unstructured text           |

Format detection is automatic by default (`--format auto`) and can be forced per run. See
[docs/supported-formats.md](docs/supported-formats.md) for field mappings and limitations.

## Installation

Requires Python 3.11 or newer.

```bash
python -m venv .venv
```

Activate it:

```bash
# Windows
.venv\Scripts\activate

# Linux/macOS
source .venv/bin/activate
```

Install the project in editable mode with development dependencies:

```bash
pip install -e ".[dev]"
```

## Quick start

```bash
hla analyze examples/logs/application.log
```

## Usage examples

Generate every report format into a directory:

```bash
hla analyze examples/logs/application.log \
  --report console \
  --report html \
  --report json \
  --report csv \
  --output-dir reports
```

Analyze a directory recursively:

```bash
hla analyze ./logs --recursive --output-dir reports
```

Anonymize IP addresses in every output:

```bash
hla analyze ./logs --recursive --anonymize --report html
```

List supported formats:

```bash
hla formats
```

Show the installed version:

```bash
hla version
```

Help is always available:

```bash
hla --help
hla analyze --help
```

## CLI commands

| Command         | Purpose                                              |
|------------------|-------------------------------------------------------|
| `hla analyze PATH` | Analyze a file or directory and produce reports      |
| `hla formats`      | List supported log formats                           |
| `hla version`      | Show the installed version                           |

Key `analyze` options: `--report` (repeatable: `console`, `html`, `json`, `csv`),
`--output-dir`, `--recursive`, `--anonymize`, `--format` (`auto`, `json`, `syslog`, `web`,
`generic`), `--language` (`es`, default, or `en`), `--max-lines`, `--encoding`, `--include`,
`--exclude`, `--top`, `--sample-size`, `--debug`.

Errors are reported as short, actionable messages without a stack trace unless `--debug` is
passed.

## Reports

- **Console** — a Rich-rendered summary: executive summary, parsing quality, severity
  distribution, top events, top IPs, heuristic findings, and warnings.
- **HTML** (`analysis.html`) — a single, self-contained file with no external resources
  (no CDNs, no remote fonts, no network calls), safe to open offline or attach to a ticket.
- **JSON** (`analysis.json`) — a stable, versioned schema (`schema_version`) for scripting
  and integration. See [docs/report-schema.md](docs/report-schema.md).
- **CSV** — one focused file per section: `summary.csv`, `severity_distribution.csv`,
  `event_signatures.csv`, `ip_statistics.csv`, `heuristic_findings.csv`, `http_statistics.csv`.

## Anonymization

Passing `--anonymize` applies **deterministic pseudonymization**: every IP address is replaced
with an alias (`IP-001`, `IP-002`, ...) assigned by sorting addresses by their `first_seen`
timestamp (ties broken by address string). Given the same input files, the alias assignment is
reproducible; if the set of log files, their timestamps, or the IP addresses present changes,
aliases can change too. Aliases are consistent within a single report — the same address always
maps to the same alias across console output, HTML, JSON, CSV, and every truncated message
sample — which also means aliases allow correlating activity within that one report.

This reduces direct exposure of IP addresses in a shared report; it is **not** irreversible
cryptographic anonymization, and it does not scrub other sensitive content (credentials,
personal data, internal identifiers) that may also appear in the logs. Always review a report
before sharing it. See [docs/security-and-privacy.md](docs/security-and-privacy.md) for details.

## Architecture (summary)

```
Readers (text/gzip) → Parsers (JSON/syslog/web/generic) → Analysis engine
  (event signatures, IP analysis, statistics, timeline, heuristics) → Reporters
  (console/HTML/JSON/CSV)
```

Parsers implement a common `BaseLogParser` interface and are looked up through a registry
that scores a sample of lines per file and falls back to a generic text parser. See
[docs/architecture.md](docs/architecture.md) for the full breakdown, a data-flow diagram,
and extension points.

## Security and privacy

- Log files are treated as **untrusted input**: no `eval`/`exec`, no shell execution, ANSI
  sequences are stripped, HTML output is escaped, lines and samples are truncated and
  limited in number.
- Everything runs **locally**. No network requests, no telemetry, no accounts.
- Log files can contain personal data, credentials, tokens, or internal identifiers.
  **Only analyze log files you own or are authorized to review.**

Full details in [docs/security-and-privacy.md](docs/security-and-privacy.md).

## Limitations

- Format detection is per-file and heuristic; a file mixing multiple formats may fall back
  to the generic parser for its entire contents.
- Classic syslog timestamps without a year assume the current year.
- Heuristic findings use fixed, documented thresholds and are not a substitute for a full
  investigation — they require human validation.
- No GeoIP, no active scanning, no SIEM integration in this version (see the roadmap).

## Roadmap

See [docs/roadmap.md](docs/roadmap.md) for planned work (external configuration, plugins,
real-time analysis, a local web interface, and beyond).

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup,
conventions, and how to add a parser, heuristic rule, or reporter.

## License

[MIT](LICENSE)

## Author

**Hernán Daniel Briceño Hernández** — [github.com/Hebrondev](https://github.com/Hebrondev)
