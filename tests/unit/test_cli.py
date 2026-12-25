"""The `vulnlake` command, installed and in process."""

import subprocess
import sysconfig
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path

import duckdb
import pytest

from tests.lake import item, save_epss, save_kev
from vulnlake import cli, http
from vulnlake.extract import inventory

NOON = datetime(2026, 12, 1, 12, tzinfo=UTC)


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
    assert "epss: no good file for 2026-06-15" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("asset", "lockfile", "problem"),
    [
        ("id: web, is_exposed: true", "pillow>=10", "not pinned to one version: 'pillow>=10'"),
        ("is_exposed: true", "pillow==10.0.0", "asset 1: id must be"),
        ("id: web", "pillow==10.0.0", "asset 1: is_exposed must be"),
        ("id: web, is_exposed: 'yes'", "pillow==10.0.0", "asset 1: is_exposed must be"),
    ],
)
def test_extract_osv_saves_nothing_from_an_inventory_that_cannot_be_loaded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, asset: str, lockfile: str, problem: str
) -> None:
    config = tmp_path / "assets.yml"
    config.write_text(f"assets:\n  - {{{asset}, lockfile: lock.txt}}\n")
    (tmp_path / "lock.txt").write_text(lockfile)
    monkeypatch.setattr(inventory, "CONFIG", config)
    monkeypatch.setattr(http, "post", lambda *_: b'{"results": [{}]}')

    with pytest.raises(ValueError, match=problem):
        cli.main(["--data-dir", str(tmp_path / "data"), "extract", "osv"])

    assert not (tmp_path / "data").exists()


def test_a_changed_lockfile_is_not_saved_while_osv_is_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config, lockfile, raw = tmp_path / "assets.yml", tmp_path / "lock.txt", tmp_path / "data/raw"
    config.write_text("assets:\n  - {id: web, is_exposed: true, lockfile: lock.txt}\n")
    monkeypatch.setattr(inventory, "CONFIG", config)
    extract = ["--data-dir", str(tmp_path / "data"), "extract", "osv"]
    lockfile.write_text("pillow==10.0.0")
    monkeypatch.setattr(http, "post", lambda *_: b'{"results": [{}]}')
    cli.main(extract)
    saved = sorted(raw.rglob("*"))
    assert {path.name for path in raw.iterdir()} == {"inventory", "osv"}

    def down(*_: object) -> bytes:
        raise ConnectionError("OSV is down")

    lockfile.write_text("pillow==10.1.0")
    monkeypatch.setattr(http, "post", down)
    with pytest.raises(ConnectionError):
        cli.main(extract)

    assert sorted(raw.rglob("*")) == saved


def test_load_reports_files_and_rows(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cli.main(["--data-dir", str(tmp_path), "load"])

    assert capsys.readouterr().out == "".join(
        f"{source}: loaded 0 files, 0 rows\n"
        for source in ("kev", "cve", "epss", "inventory", "osv")
    )


@pytest.mark.parametrize(
    ("missing", "message"),
    [
        (True, "uv run vulnlake --lake aws pull"),
        (False, "kev.json does not match its recorded hash"),
    ],
)
def test_a_source_that_cannot_be_loaded_does_not_hold_back_the_others(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
    missing: bool,
    message: str,
) -> None:
    save_kev(tmp_path, NOON, [item("CVE-1-1")])
    save_epss(tmp_path, NOON, {"CVE-1-1": 0.2})
    (raw,) = (tmp_path / "raw").rglob("kev.json")
    if missing:
        raw.unlink()
    else:
        raw.write_bytes(b"{}")

    with pytest.raises(SystemExit) as stop:
        cli.main(["--data-dir", str(tmp_path), "load"])

    assert stop.value.code == 1
    printed = capsys.readouterr()
    assert message in printed.err + caplog.text
    assert printed.err.endswith("load: failed sources: kev\n")
    assert "epss: loaded 1 files, 1 rows" in printed.out
    with duckdb.connect(str(tmp_path / "lake.duckdb"), read_only=True) as connection:
        assert connection.execute("select count(*) from bronze.epss_daily").fetchone() == (1,)
