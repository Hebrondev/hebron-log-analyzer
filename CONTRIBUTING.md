# Contributing to Hebron Log Analyzer

Thanks for considering a contribution. This document covers local setup, conventions, and how
to extend the three main extension points: parsers, heuristic rules, and reporters.

## Local setup

```bash
python -m venv .venv
```

```bash
# Windows
.venv\Scripts\activate
# Linux/macOS
source .venv/bin/activate
```

```bash
pip install -e ".[dev]"
pre-commit install
```

## Before opening a pull request

Run the full local quality gate:

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov=hebron_log_analyzer --cov-report=term-missing
bandit -r src
pip check
```

Or, if you have `make` available:

```bash
make check
```

All of the above run in CI on every pull request across Ubuntu/Windows and Python 3.11/3.12;
a PR won't be mergeable if any of them fail.

## Conventions

- **Code and comments in English.** Docstrings should explain the *why*, not restate the code.
- **Type hints everywhere.** `mypy --strict` must pass on `src/`.
- **Small, focused functions and classes.** Prefer composition over inheritance where it's not
  clearly the better fit.
- **No premature abstraction.** Don't add configuration, flags, or indirection for a
  hypothetical future need — extend when there's a concrete second use case.
- **Tests accompany behavior changes.** New parsers, heuristics, and reporters need unit tests;
  end-to-end behavior changes need an integration test.

## Commit messages

This project documents [Conventional Commits](https://www.conventionalcommits.org/) as a
recommendation (not enforced by tooling):

```
feat: add support for CEF-formatted logs
fix: correct IPv6 extraction for compressed addresses
docs: clarify anonymization behavior in README
test: add coverage for the sensitive-path-probing heuristic
refactor: extract severity mapping into its own module
```

## How to add a parser

1. Create `src/hebron_log_analyzer/parsers/your_format_parser.py` implementing
   `BaseLogParser` (see `parsers/base.py`): a `format_id`, a `display_name`, `_looks_like_match`
   (used by the default confidence scoring), and `parse_line`.
2. `parse_line` must **always** return a `LogEntry`, even for lines it can't interpret — set
   `parsed_successfully=False` rather than raising.
3. Register the new parser in `ParserRegistry.__init__` (`parsers/registry.py`).
4. Add the format to `LogFormat` in `models.py` and to the CLI's `--format` choices in
   `cli.py`.
5. Add unit tests covering: successful parsing, an unparsable line, and `detect_confidence`
   against both a matching and a non-matching sample.
6. Document the format in `docs/supported-formats.md`.

## How to add a heuristic rule

1. Add any new thresholds to `HeuristicThresholds` in `config.py` — never hardcode a magic
   number inside the rule itself.
2. Add a method to `HeuristicEngine` (`analysis/heuristics.py`) that returns a
   `HeuristicFinding | None`, and append it to the tuple built in `evaluate()`.
3. Every finding must include a `recommendation` and a `false_positive_note` — keep the
   framing as a lead to validate, never as a confirmed incident.
4. Add unit tests covering both the "fires" and "does not fire below threshold" cases.
5. Document the rule in the README and in `docs/security-and-privacy.md`.

## How to add a reporter

1. Implement `BaseReporter.generate(summary, output_dir) -> tuple[Path, ...]`
   (`reporting/base.py`). Reporters must depend only on `AnalysisSummary`, never on the parser
   or engine internals.
2. If your reporter renders untrusted text (messages, samples, IPs), make sure it's escaped
   or sanitized appropriately for its output medium.
3. Register it in the CLI's `--report` choices (`cli.py`).
4. Add unit tests verifying the output is well-formed and that untrusted sample content is
   properly escaped/sanitized.
5. Update the README's "Reports" section and `docs/report-schema.md` if you're adding a new
   structured format.

## Reporting bugs / requesting features

Please use the issue templates under `.github/ISSUE_TEMPLATE/`. When reporting a bug, include
a small, fully synthetic log snippet that reproduces the issue — never attach real or
production log data.
