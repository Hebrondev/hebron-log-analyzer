import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from hebron_log_analyzer import __version__
from hebron_log_analyzer.cli import app
from tests.integration.cli_helpers import unstyled_output

FIXTURES = Path(__file__).parent.parent / "fixtures"
runner = CliRunner()


def test_version_command() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


def test_formats_command() -> None:
    result = runner.invoke(app, ["formats"])
    assert result.exit_code == 0
    assert "json" in result.stdout
    assert "syslog" in result.stdout


def test_help_command() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "analyze" in result.stdout


def test_analyze_help() -> None:
    result = runner.invoke(app, ["analyze", "--help"])
    assert result.exit_code == 0
    assert "--report" in unstyled_output(result)


def test_analyze_console_report_on_fixture_file() -> None:
    result = runner.invoke(app, ["analyze", str(FIXTURES / "sample_app.log")])
    assert result.exit_code == 0
    assert "Resumen ejecutivo" in result.stdout


def test_analyze_missing_path_produces_friendly_error() -> None:
    result = runner.invoke(app, ["analyze", "/no/such/path/does-not-exist.log"])
    assert result.exit_code == 1
    assert "La ruta de entrada no existe" in result.stdout
    assert "The input path does not exist" not in result.stdout
    assert "Traceback" not in result.stdout


def test_analyze_invalid_format_option() -> None:
    result = runner.invoke(
        app, ["analyze", str(FIXTURES / "sample_app.log"), "--format", "not-a-format"]
    )
    assert result.exit_code == 1
    assert "--format" in result.stdout
    assert "not-a-format" in result.stdout


def test_analyze_invalid_report_option() -> None:
    result = runner.invoke(
        app, ["analyze", str(FIXTURES / "sample_app.log"), "--report", "not-a-report"]
    )
    assert result.exit_code == 1
    assert "--report" in result.stdout
    assert "not-a-report" in result.stdout


def test_analyze_invalid_argument_type_is_usage_error() -> None:
    result = runner.invoke(
        app, ["analyze", str(FIXTURES / "sample_app.log"), "--top", "not-an-int"]
    )
    output = unstyled_output(result)

    assert result.exit_code == 2
    assert isinstance(result.exception, SystemExit)
    assert result.exception.code == 2
    assert "--top" in output
    assert "not-an-int" in output
    assert "Traceback" not in output


def test_analyze_writes_all_report_files(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "analyze",
            str(FIXTURES / "sample_app.log"),
            "--report",
            "json",
            "--report",
            "csv",
            "--report",
            "html",
            "--output-dir",
            str(tmp_path),
        ],
    )
    assert result.exit_code == 0
    assert (tmp_path / "analysis.json").exists()
    assert (tmp_path / "analysis.html").exists()
    assert (tmp_path / "summary.csv").exists()


@pytest.mark.skipif(
    sys.platform.startswith("win"),
    reason="POSIX permission bits are not reliably enforced on Windows",
)
def test_analyze_reports_permission_error_gracefully(tmp_path: Path) -> None:
    restricted = tmp_path / "restricted.log"
    restricted.write_text("2024-01-01 10:00:00 INFO hello\n", encoding="utf-8")
    restricted.chmod(0o000)
    try:
        result = runner.invoke(app, ["analyze", str(restricted), "--language", "en"])
    finally:
        restricted.chmod(0o644)
    output = unstyled_output(result)
    assert result.exit_code == 1
    assert isinstance(result.exception, SystemExit)
    assert result.exception.code == 1
    assert (
        "Error: The file or directory could not be read due to insufficient permissions." in output
    )
    assert "Traceback" not in output
