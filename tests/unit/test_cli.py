"""Smoke tests for the installed `vulnlake` command."""

import subprocess
import sysconfig
from importlib.metadata import version
from pathlib import Path


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    command = Path(sysconfig.get_path("scripts")) / "vulnlake"
    return subprocess.run([command, *args], capture_output=True, text=True, check=False)


def test_version_option_prints_the_installed_version() -> None:
    result = run_cli("--version")

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"vulnlake {version('vulnlake')}"


def test_running_without_a_command_prints_usage_and_fails() -> None:
    result = run_cli()

    assert result.returncode == 2, result.stderr
    assert result.stderr.startswith("usage: vulnlake")
