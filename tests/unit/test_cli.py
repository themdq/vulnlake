"""The `vulnlake` command, installed and in process."""

import subprocess
import sysconfig
from importlib.metadata import version
from pathlib import Path

import pytest

from vulnlake import cli, http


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


def test_extract_epss_fails_loudly_when_a_past_day_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(http, "get", lambda _: None)

    with pytest.raises(SystemExit) as stop:
        cli.main(["--data-dir", str(tmp_path), "extract", "epss", "--from", "2026-06-15"])

    assert stop.value.code == 1
    assert "epss: no file for 2026-06-15" in capsys.readouterr().err


def test_load_reports_files_and_rows(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cli.main(["--data-dir", str(tmp_path), "load"])

    assert capsys.readouterr().out == "".join(
        f"{source}: loaded 0 files, 0 rows\n"
        for source in ("kev", "cve", "epss", "inventory", "osv")
    )
