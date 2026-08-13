# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-07-30

### Added

- Initial MVP release of Hebron Log Analyzer as a local CLI (`hla`).
- Streaming readers for plain-text and gzip-compressed log files.
- Extensible parser registry with automatic format detection and a confidence-based fallback
  to a generic text parser; parsers for JSON Lines, syslog (RFC 3164), and Apache/Nginx
  "combined" access logs.
- Severity normalization across common spellings (`WARN`, `ERR`, `FATAL`, `SEVERE`, ...).
- IPv4/IPv6 extraction and RFC-based classification using only the standard library, with no
  GeoIP or network lookups.
- Deterministic IP anonymization (`--anonymize`) applied consistently across every reporter.
- Conservative event signature normalization and grouping, with a stable, hash-derived
  signature id.
- Aggregate statistics: severity/parser/source/file counts, HTTP status/method breakdowns, and
  an automatically bucketed timeline (minute/hour/day).
- Six transparent, threshold-based heuristic rules: repeated authentication failures, HTTP 5xx
  spikes, repeated HTTP 404 from a single IP, sensitive path probing, critical error
  repetition, and access-denied repetition.
- Four independent reporters: a Rich-powered console report, a single self-contained HTML
  report, a versioned JSON schema, and a set of focused CSV files.
- `hla analyze`, `hla formats`, and `hla version` commands.
- Synthetic example logs and a demo HTML report under `examples/`.
- Full English and Spanish documentation (`README.md`, `README.es.md`, and `docs/`).
- Test suite (unit + integration) with over 85% coverage on core modules, plus Ruff, Mypy
  (strict), and Bandit checks wired into GitHub Actions across Ubuntu/Windows and
  Python 3.11/3.12.

[0.1.0]: https://github.com/Hebrondev/hebron-log-analyzer/releases/tag/v0.1.0
