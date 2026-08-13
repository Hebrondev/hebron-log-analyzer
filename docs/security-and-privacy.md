# Security and Privacy

> Only analyze log files you own or are authorized to review.

## Sensitive data in log files

Log files were not designed with privacy in mind, and frequently contain:

- Personal data (names, email addresses, session identifiers).
- Credentials, tokens, or API keys accidentally logged.
- IP addresses, which are personal data under some privacy regulations.
- Internal identifiers, hostnames, and file paths that reveal infrastructure details.
- Sensitive request paths (e.g. `/admin`, `/.env`) that hint at application structure.

Hebron Log Analyzer does not attempt to detect or redact all of these categories — it focuses
specifically on IP addresses (via `--anonymize`) because they are extractable deterministically
and unambiguously. You are responsible for reviewing generated reports before sharing them, and
for ensuring you are authorized to analyze the input files in the first place.

## Local processing only

- No network requests are made at any point during analysis or report generation.
- No telemetry, analytics, or usage data is collected or transmitted.
- No accounts, API keys, or external services are required.
- Reports are written only to the output directory you specify; nothing is written to hidden
  or unexpected locations.

You can verify this yourself: the dependency list (`typer`, `rich`, `python-dateutil`,
`jinja2`) contains no networking libraries, and `bandit`/`pip-audit` are run in CI on every
change.

## Untrusted input handling

Log files are treated as **untrusted input** throughout the codebase:

- No `eval`, no `exec`, no `shell=True`, and log content is never executed as code or shell
  commands.
- ANSI escape sequences and control characters are stripped from every line before it is
  displayed or embedded in a report, preventing a malicious log line from manipulating a
  terminal or injecting hidden content.
- All text embedded into the HTML report is escaped (via Jinja2's autoescaping), preventing
  HTML/JavaScript injection from log content.
- Lines longer than a configured limit are truncated before being stored or displayed.
- Only a limited number of message/unparsed-line samples are retained and shown per report —
  full log contents are never dumped into a report.
- File paths are handled through `pathlib`; output directories are created explicitly rather
  than inferred from untrusted input.
- Permission errors, missing files, files removed mid-run, and non-UTF-8/binary content are
  caught and reported as warnings rather than crashing the whole analysis.

## Anonymization (`--anonymize`)

`--anonymize` applies **deterministic pseudonymization**, not irreversible cryptographic
anonymization. When enabled, every IP address encountered during analysis is replaced with an
alias (`IP-001`, `IP-002`, ...). Precise behavior:

- **Assignment order**: aliases are assigned by sorting the distinct IP addresses seen in the
  run by their `first_seen` timestamp (the earliest entry mentioning that address); ties are
  broken by the address string itself. This is not necessarily the order lines were read from
  disk — it's the chronological order of the data.
- **Reproducible given the same input**: analyzing the same set of log files again produces the
  same alias assignment, since it is derived entirely from the log content (timestamps and
  addresses), not from a per-run random seed.
- **Not stable across different input**: if the set of log files, their timestamps, or the IP
  addresses present changes, the alias assignment can change too.
- **Consistent within a report, which enables correlation within it**: the same address always
  maps to the same alias across every section of that report — console output, the HTML report,
  the JSON payload, all CSV files, and every truncated message sample — which also means the
  aliases let a reader correlate activity across sections of that same report.
- **Not reversible from the report alone**: the alias carries no information about the original
  address, and the mapping only exists in memory for the duration of the run. It is a
  pseudonymization technique that reduces direct IP exposure, not a cryptographic guarantee — it
  does not scrub other sensitive content (credentials, personal data, internal identifiers) that
  may also appear in the logs. Review a report before sharing it.
- **Classification is computed before anonymization**: an address's public/private/loopback/...
  classification reflects the real address, even though the displayed label is the alias.

Note on IANA documentation ranges: Python's standard `ipaddress` module classifies
`192.0.2.0/24`, `198.51.100.0/24`, and `203.0.113.0/24` (reserved for documentation by RFC 5737)
as **private**, since they are non-routable on the public internet. This is expected, standard-
library behavior, not a bug — it's why the example logs in `examples/logs/` show these
addresses classified as "private" even though they're conventionally used to stand in for
public IPs in documentation.

## Heuristic findings: scope and limitations

The six heuristic rules (see the README and [docs/report-schema.md](report-schema.md)) apply
fixed, centrally configured thresholds (see `hebron_log_analyzer/config.py`) to surface
patterns that *may* warrant a closer look. They are explicitly **not**:

- Proof of malicious activity.
- A substitute for a proper security investigation or incident response process.
- Tuned per-environment — the default thresholds are generic and may need adjustment for your
  traffic patterns.

Every finding includes a `false_positive_note` explaining common benign explanations (shared
IPs behind NAT, automated retries, legitimate scanners, etc.), and every report — console and
HTML — states plainly:

> Heuristic findings are not proof of malicious activity and must be validated in context.

## Authorized use

This tool is intended for reviewing logs you own or are explicitly authorized to analyze —
your own systems, systems you support professionally, or logs shared with you for a security
engagement. It performs no active scanning, no network probing, and no interaction with the
systems that produced the logs; it only reads local files you point it at.
