"""Integration test for the ``python -m hebron_log_analyzer`` entry point."""

from __future__ import annotations

import subprocess
import sys


def test_module_entry_point_help() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "hebron_log_analyzer", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0
    assert "Usage" in result.stdout
    assert "analyze" in result.stdout
    assert "Traceback" not in result.stdout
    assert "Traceback" not in result.stderr
