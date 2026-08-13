# Roadmap

This roadmap reflects current intent, not a commitment or a schedule. Items may be reordered,
split, or dropped as real usage surfaces better priorities. See [CHANGELOG.md](../CHANGELOG.md)
for what has actually shipped.

## 0.1.0 — Initial MVP (current)

Local CLI, multi-format parsing with automatic detection, event signature grouping, IP
analysis and anonymization, statistics, timeline, six heuristic rules, and four reporters
(console, HTML, JSON, CSV).

## 0.2 — Configuration and extensibility

- External configuration file (e.g. `hla.toml`) for heuristic thresholds, sensitive path
  lists, and default report options, instead of only CLI flags and code-level defaults.
- Additional heuristic rules based on real-world feedback.
- A lightweight plugin mechanism for third-party parsers and reporters, building on the
  existing `BaseLogParser`/`BaseReporter` interfaces.

## 0.3 — Real-time and continuous analysis

- Real-time (tail -f style) analysis of actively growing log files.
- File watching to pick up new files in a monitored directory automatically.
- Incremental re-analysis instead of a full re-scan on every run.

## 0.4 — Local web interface

- A local-only web UI (no external hosting, no cloud component) for browsing reports
  interactively, replacing the need to open a static HTML file for larger analyses.

## Future / unscheduled

- Sigma rule support for heuristic/detection definitions.
- SIEM integrations (e.g. forwarding findings, not raw logs, to external systems).
- Interactive dashboards beyond the current static HTML report.
- Cross-file correlation (linking related events across multiple log sources within one run).
- SARIF export for heuristic findings, to integrate with code-scanning-style tooling.
- A local HTTP API for programmatic access, still fully local and network-isolated by default.
- An optional, strictly opt-in assisted-analysis mode that keeps all processing local and
  never sends log content anywhere without explicit, per-run consent.

None of the above are implemented in 0.1.0.
