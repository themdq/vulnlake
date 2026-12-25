"""The daily command, after the local copy has fallen behind."""

import gzip
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import duckdb
import pytest

from tests.git_upstream import GitUpstream
from tests.integration.test_worklist import ADVISORIES, save_matches, save_snapshot
from tests.lake import cve_record, item, save_cve_changes, save_epss, save_kev
from vulnlake import backtest, cli, dbt, http
from vulnlake.extract import cve, kev
from vulnlake.lake.catalog import local_catalog

TODAY = datetime.now(UTC).date()


def commit_catalog(repo: GitUpstream, cves: list[str]) -> None:
    items = [
        {
            "cveID": cve,
            "vendorProject": "v",
            "product": "p",
            "vulnerabilityName": "n",
            "dateAdded": "2026-06-01",
            "shortDescription": "d",
            "requiredAction": "a",
            "dueDate": "2026-12-25",
            "knownRansomwareCampaignUse": "Unknown",
        }
        for cve in cves
    ]
    when = f"2026-06-0{len(cves)}T00:00:00Z"  # before the backtest window
    repo.commit({kev.FILENAME: json.dumps({"vulnerabilities": items})}, when)


def commit_record(repo: GitUpstream, cve_id: str, when: str) -> None:
    record = {"cveMetadata": {"cveId": cve_id, "state": "PUBLISHED"}, "containers": {"cna": {}}}
    name = f"cves/2026/0xxx/{cve_id}.json"
    repo.commit({name: json.dumps(record)}, when)


def test_daily_catches_up_after_three_missed_days(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    upstream = GitUpstream(tmp_path / "kev")
    cve_list = GitUpstream(tmp_path / "cves")
    published = [TODAY - timedelta(days=4)]

    def get(url: str) -> bytes | None:
        for day in published:
            if str(day) in url:
                header = f"#model_version:v9,score_date:{day}T12:00:00Z"
                text = f"{header}\ncve,epss,percentile\nCVE-1-1,0,0"
                return gzip.compress(text.encode())
        return None

    monkeypatch.setattr(kev, "URL", upstream.url)
    monkeypatch.setattr(cve, "URL", cve_list.url)
    monkeypatch.setattr(http, "get", get)

    def post(url: str, body: bytes) -> bytes:
        return json.dumps({"results": [{} for _ in json.loads(body)["queries"]]}).encode()

    monkeypatch.setattr(http, "post", post)
    daily = ["--data-dir", str(tmp_path / "data"), "daily", "--from", str(published[0])]

    commit_catalog(upstream, ["CVE-2026-0001"])
    commit_record(cve_list, "CVE-2026-0001", "2026-12-01T00:00:00Z")
    with pytest.raises(SystemExit):  # three past days are missing, and it says so
        cli.main(daily)
    assert stale(tmp_path) == (1, 1), "what did arrive is loaded anyway"

    commit_catalog(upstream, ["CVE-2026-0001", "CVE-2026-0002"])
    commit_record(cve_list, "CVE-2026-0002", "2026-12-02T00:00:00Z")
    published += [TODAY - timedelta(days=n) for n in range(4)]
    cli.main(daily)

    assert stale(tmp_path) == (2, 5)

    (tmp_path / "data" / "extract" / "gold.cve_signal.parquet").unlink()
    cli.main(["--data-dir", str(tmp_path / "data"), "build"])
    assert (tmp_path / "data" / "extract" / "gold.cve_signal.parquet").exists()


def osv_in_the_lake(data: Path) -> tuple[list[str], list[str]]:
    """The OSV snapshots in bronze, and those that the manifest table has as loaded."""
    with local_catalog(data) as catalog:
        bronze = catalog.load_table("bronze.osv_match").scan().to_arrow().to_pylist()
        manifest = catalog.load_table("ops.manifest").scan().to_arrow().to_pylist()
    return (
        sorted({row["source_version"] for row in bronze}),
        sorted(row["source_version"] for row in manifest if row["source"] == "osv"),
    )


def test_osv_waits_for_the_inventory_it_was_asked_about(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """New matches beside an old inventory join on nothing, and vulnerabilities disappear."""
    first, second = (datetime(2026, 12, day, 18, tzinfo=UTC) for day in (1, 2))

    def save(when: datetime, version: str) -> None:
        assets = [{"id": "web", "is_exposed": True, "lockfile": f"pillow=={version}"}]
        save_snapshot(tmp_path, "inventory", when, json.dumps({"assets": assets}).encode())
        save_matches(tmp_path, when, ADVISORIES)

    load = ["--data-dir", str(tmp_path), "load"]
    save(first, "10.0.0")
    cli.main(load)
    save(second, "10.1.0")
    save_kev(tmp_path, second, [item("CVE-1-1")])
    (raw,) = (tmp_path / "raw" / "inventory" / "2026-12-02").rglob("inventory")
    content = raw.read_bytes()
    raw.unlink()
    capsys.readouterr()

    with pytest.raises(SystemExit) as stop:
        cli.main(load)

    assert stop.value.code == 1
    printed = capsys.readouterr()
    assert "osv: held back, because inventory was not loaded" in printed.err
    assert printed.err.endswith("load: failed sources: inventory, osv\n")
    assert "kev: loaded 1 files, 1 rows" in printed.out
    assert osv_in_the_lake(tmp_path) == ([first.isoformat()], [first.isoformat()])

    raw.write_bytes(content)
    cli.main(load)

    assert "inventory: loaded 1 files, 1 rows" in capsys.readouterr().out
    both = [first.isoformat(), second.isoformat()]
    assert osv_in_the_lake(tmp_path) == (both, both)


def test_backtest_writes_no_report_if_a_source_was_not_loaded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for source in ("kev", "cve", "osv", "epss"):
        monkeypatch.setattr(cli, f"_extract_{source}", lambda _: None)
    monkeypatch.setattr(cli, "_build", lambda _: None)
    reports: list[object] = []
    monkeypatch.setattr(backtest, "write_report", lambda **options: reports.append(options))
    save_kev(tmp_path, datetime(2026, 12, 1, tzinfo=UTC), [item("CVE-1-1")])
    next((tmp_path / "raw").rglob("kev.json")).unlink()

    with pytest.raises(SystemExit) as stop:
        cli.main(["--data-dir", str(tmp_path), "backtest", "--output", str(tmp_path / "report")])

    assert stop.value.code == 1
    assert reports == []


def stale(tmp_path: Path) -> tuple[int, int]:
    with duckdb.connect(str(tmp_path / "data" / "lake.duckdb"), read_only=True) as connection:
        query = """
            select (select count(*) from silver.kev_history where is_current),
                   (select count(distinct score_date) from silver.epss_daily)
        """
        ((kev_rows, epss_days),) = connection.execute(query).fetchall()
    return kev_rows, epss_days


def test_build_warns_about_normal_gaps_but_stops_on_a_broken_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """One lake for all of it, because each dbt start takes seconds."""
    noon = datetime(2026, 12, 1, 12, tzinfo=UTC)
    day = timedelta(days=1)
    save_cve_changes(
        tmp_path, [(noon, cve_record(cve_id, 5.0)) for cve_id in ("CVE-1-1", "CVE-1-2")]
    )
    save_epss(tmp_path, noon, {"CVE-1-1": 0.2})  # and no file for the next day
    listed = [
        item("CVE-1-1", dateAdded="2026-12-02"),
        item("CVE-1-2", dateAdded="2026-12-03"),  # judged by the missing EPSS file
        item("CVE-1-3", dateAdded="2026-12-02"),  # has no CVE record
    ]
    save_kev(tmp_path, noon + 2 * day, listed)
    build = ["--data-dir", str(tmp_path), "build"]
    cli.main(["--data-dir", str(tmp_path), "load"])
    capsys.readouterr()

    cli.main(build)

    printed = capsys.readouterr()
    assert sorted(printed.err.splitlines()) == [
        "dbt: warning: backtest_days_all_have_epss, rows: 1",
        "dbt: warning: every_kev_entry_is_in_dim_cve, rows: 1",
    ]
    assert printed.out == "dbt: build passed\n"
    extract = tmp_path / "extract"
    before = {path.name: path.stat().st_mtime_ns for path in extract.iterdir()}
    assert {"gold.backtest_event.parquet", "backtest_summary.json"} <= before.keys()

    with duckdb.connect(str(tmp_path / "lake.duckdb")) as connection:
        connection.execute("insert into gold.backtest_workload from gold.backtest_workload limit 1")
    with pytest.raises(dbt.DbtError, match="FAIL 1 backtest_workload_key_is_unique"):
        dbt.run(tmp_path / "lake.duckdb", "test", "--select", "backtest_workload")

    with duckdb.connect(str(tmp_path / "lake.duckdb")) as connection:
        connection.execute("load iceberg")
        connection.execute("create table twice as from bronze.cve_change")
        connection.execute("insert into twice from bronze.cve_change")
        connection.execute("create or replace view bronze.cve_change as from twice")
    with pytest.raises(dbt.DbtError, match="FAIL 2 cve_change_has_one_row_per_cve_and_time"):
        cli.main(build)
    assert {path.name: path.stat().st_mtime_ns for path in extract.iterdir()} == before
