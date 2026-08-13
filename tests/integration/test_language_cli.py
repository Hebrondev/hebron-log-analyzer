"""Integration coverage for --language and its interaction with --anonymize."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from typer.testing import CliRunner

from hebron_log_analyzer.cli import app
from tests.integration.cli_helpers import unstyled_output

FIXTURES = Path(__file__).parent.parent / "fixtures"
runner = CliRunner()


def _run_missing_path(language: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "hebron_log_analyzer",
            "analyze",
            "archivo-que-no-existe.log",
            "--language",
            language,
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def test_missing_input_path_is_localized_in_spanish_subprocess() -> None:
    result = _run_missing_path("es")
    output = result.stdout + result.stderr

    assert result.returncode != 0
    assert "Error: La ruta de entrada no existe: archivo-que-no-existe.log" in output
    assert "The input path does not exist" not in output
    assert "Traceback" not in output


def test_missing_input_path_is_localized_in_english_subprocess() -> None:
    result = _run_missing_path("en")
    output = result.stdout + result.stderr

    assert result.returncode != 0
    assert "Error: The input path does not exist: archivo-que-no-existe.log" in output
    assert "Traceback" not in output


def test_spanish_is_the_default_language() -> None:
    result = runner.invoke(app, ["analyze", str(FIXTURES / "sample_app.log")])
    assert result.exit_code == 0
    assert "Resumen ejecutivo" in result.stdout
    assert "Executive Summary" not in result.stdout


def test_english_via_language_flag() -> None:
    result = runner.invoke(app, ["analyze", str(FIXTURES / "sample_app.log"), "--language", "en"])
    assert result.exit_code == 0
    assert "Executive Summary" in result.stdout
    assert "Resumen ejecutivo" not in result.stdout


def test_invalid_language_value_is_rejected() -> None:
    result = runner.invoke(app, ["analyze", str(FIXTURES / "sample_app.log"), "--language", "fr"])
    assert result.exit_code == 1
    assert "fr" in result.stdout


def test_anonymize_works_with_spanish(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "analyze",
            str(FIXTURES / "sample_app.log"),
            "--anonymize",
            "--report",
            "json",
            "--output-dir",
            str(tmp_path),
        ],
    )
    assert result.exit_code == 0
    data = json.loads((tmp_path / "analysis.json").read_text(encoding="utf-8"))
    assert data["language"] == "es"
    assert data["anonymized"] is True
    serialized = json.dumps(data)
    assert "198.51.100.23" not in serialized


def test_anonymize_works_with_english(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "analyze",
            str(FIXTURES / "sample_app.log"),
            "--anonymize",
            "--language",
            "en",
            "--report",
            "json",
            "--output-dir",
            str(tmp_path),
        ],
    )
    assert result.exit_code == 0
    data = json.loads((tmp_path / "analysis.json").read_text(encoding="utf-8"))
    assert data["language"] == "en"
    assert data["anonymized"] is True
    serialized = json.dumps(data)
    assert "198.51.100.23" not in serialized


def test_help_output_is_spanish_by_default() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "análisis" in result.stdout.lower() or "ciberseguridad" in result.stdout.lower()


def test_analyze_help_mentions_language_option() -> None:
    result = runner.invoke(app, ["analyze", "--help"])
    assert result.exit_code == 0
    assert "--language" in unstyled_output(result)


def test_help_text_is_english_when_language_en_precedes_help_in_real_argv() -> None:
    """The static --help text is pre-scanned from real sys.argv (see cli.py), so this
    can only be verified via a real subprocess invocation, not CliRunner."""
    result = subprocess.run(
        [sys.executable, "-m", "hebron_log_analyzer", "analyze", "--language", "en", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert "Replace IP addresses with stable aliases" in result.stdout
    assert "Reemplaza direcciones IP" not in result.stdout
