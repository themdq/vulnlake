"""Inventory to deadlines, on cases small enough to check by hand.

Everything is first matched on 2026-12-01, so that is the clock start unless KEV was earlier.
"""

import json
from compression import zstd
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest

from tests.lake import cve_record, item, save_cve_changes, save_epss, save_kev, truncate_lake
from vulnlake import cli, dbt, extract_parquet
from vulnlake.raw_store import RawStore

MATCHED = datetime(2026, 12, 1, 18, tzinfo=UTC)
WITHOUT_BACKTEST = ("--exclude", "backtest_event+", "backtest_workload+")
CORS, PILLOW = "pkg:pypi/flask-cors@4.0.2", "pkg:pypi/pillow@10.0.0"


def advisory(osv_id: str, cve: str | None, package: str, fixed: str | None) -> dict[str, Any]:
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    return {
        "id": osv_id,
        "modified": "2026-11-01T00:00:00Z",
        "aliases": [cve] if cve else [],
        "affected": [
            {
                "package": {"name": package, "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        ],
    }


ADVISORIES = [
    advisory("GHSA-1", "CVE-1-1", "flask-cors", "5.0.0"),
    advisory("GHSA-2", "CVE-1-2", "flask-cors", "6.0.0"),
    advisory("GHSA-3", "CVE-1-3", "flask-cors", "4.0.3"),
    advisory("PYSEC-3", "CVE-1-3", "flask-cors", "4.0.3"),  # the same CVE, twice
    advisory("GHSA-4", "CVE-1-4", "flask-cors", None),
    advisory("GHSA-5", "CVE-1-5", "pillow", "10.0.1"),
    advisory("GHSA-6", None, "pillow", "10.0.1"),
]


def save_snapshot(data: Path, source: str, when: datetime, content: bytes) -> None:
    RawStore(data / "raw").save(
        source=source,
        source_version=when.isoformat(),
        source_date=when.date(),
        run_id="run-1",
        filename=source,
        content=content,
        known_at=when,
        fetched_at=when,
    )


def save_matches(data: Path, when: datetime, advisories: list[dict[str, Any]]) -> None:
    def ids(package: str) -> list[str]:
        return [a["id"] for a in advisories if a["affected"][0]["package"]["name"] == package]

    snapshot = {
        "matches": {CORS: ids("flask-cors"), PILLOW: ids("pillow")},
        "advisories": {a["id"]: a for a in advisories},
    }
    save_snapshot(data, "osv", when, zstd.compress(json.dumps(snapshot).encode()))


def load_bronze(data: Path) -> None:
    """Save the raw files of every case, and load them."""
    listed_early = item("CVE-1-1", dateAdded="2026-11-20")
    save_kev(data, datetime(2026, 11, 20, 15, tzinfo=UTC), [listed_early])
    listed_late = item("CVE-1-2", dateAdded="2026-12-02")
    save_kev(data, MATCHED + timedelta(days=1), [listed_early, listed_late])
    save_cve_changes(
        data,
        [
            (datetime(2026, 11, 1, tzinfo=UTC), record)
            for record in (
                cve_record("CVE-1-1", 5.0, "active", "yes", "total"),
                cve_record("CVE-1-2", 9.8),  # never assessed
                cve_record("CVE-1-3", 5.0, "none", "yes", "partial"),
                cve_record("CVE-1-5", 5.0, "none", "no", "partial"),
            )
        ],
    )
    for day in (1, 2):
        save_epss(data, datetime(2026, 12, day, 12, tzinfo=UTC), {"CVE-1-5": 0.2})
    assets = [
        {"id": "web", "is_exposed": True, "lockfile": "flask-cors==4.0.2\npillow==10.0.0"},
        {"id": "batch", "is_exposed": False, "lockfile": "pillow==10.0.0"},
    ]
    save_snapshot(data, "inventory", MATCHED, json.dumps({"assets": assets}).encode())
    save_matches(data, MATCHED, ADVISORIES)
    without_cve_3 = [a for a in ADVISORIES if not a["id"].endswith("-3")]
    save_matches(data, MATCHED + timedelta(days=1), without_cve_3)
    cli.main(["--data-dir", str(data), "load"])


@pytest.fixture(scope="module")
def lake(tmp_path_factory: pytest.TempPathFactory) -> Path:
    data = tmp_path_factory.mktemp("worklist")
    load_bronze(data)
    # The backtest has its own fixture: test_backtest.py.
    dbt.run(data / "lake.duckdb", "build", *WITHOUT_BACKTEST, artifacts=data)
    with duckdb.connect(str(data / "lake.duckdb")) as connection:
        connection.execute(
            """
            create table gold.backtest_event
                (rule_name text, outcome text, as_of_date date, kev_known_at timestamptz);
            create table gold.backtest_workload
                (rule_name text, as_of_date date, flagged_count bigint, total_count bigint);
            insert into gold.backtest_workload
                values ('signal', '2026-12-02', 1, 5), ('signal', '2026-12-03', 1, 5);
            """
        )
    rules = dbt.load_rules()
    extract_parquet.write(data / "lake.duckdb", data / "extract", rules, date(2026, 12, 3))
    return data / "lake.duckdb"


def deadlines(lake: Path, day: str) -> list[tuple[Any, ...]]:
    with duckdb.connect(str(lake), read_only=True) as connection:
        return connection.execute(
            """
            select asset_id, cve_id, bod_outcome, clock_start, due_date, ssvc_assumed, tier
            from gold.asset_deadline where as_of_date = ? order by asset_id desc, cve_id
            """,
            [day],
        ).fetchall()


def test_deadlines_on_the_first_day(lake: Path) -> None:
    first = date(2026, 12, 1)
    assert deadlines(lake, "2026-12-02") == [
        ("web", "CVE-1-1", "3DF", date(2026, 11, 20), date(2026, 11, 23), False, "Exploited"),
        ("web", "CVE-1-2", "60D", first, date(2027, 1, 30), True, "Severe"),
        ("web", "CVE-1-3", "14D", first, date(2026, 12, 15), False, "Backlog"),
        ("web", "CVE-1-4", "60D", first, date(2027, 1, 30), True, "Backlog"),  # no CVE record
        ("web", "CVE-1-5", "60D", first, date(2027, 1, 30), False, "Likely"),
        ("batch", "CVE-1-5", "FSU", first, None, False, "Likely"),
    ]


def test_a_later_kev_listing_tightens_the_deadline_but_not_the_clock(lake: Path) -> None:
    rows = {(row[0], row[1]): row for row in deadlines(lake, "2026-12-03")}

    assert rows["web", "CVE-1-2"][2:] == (
        "3DF",
        date(2026, 12, 1),
        date(2026, 12, 4),
        True,
        "Exploited",
    )
    assert ("web", "CVE-1-3") not in rows, "OSV no longer matches it"


def test_signal_says_why(lake: Path) -> None:
    with duckdb.connect(str(lake), read_only=True) as connection:
        rows = connection.execute(
            """
            select cve_id, reason, ssvc_missing from gold.cve_signal
            where as_of_date = '2026-12-02' order by cve_id
            """
        ).fetchall()
    assert rows == [
        ("CVE-1-1", "kev_listed", False),
        ("CVE-1-2", "cvss_at_least 9.0", True),
        ("CVE-1-3", None, False),
        ("CVE-1-4", None, True),
        ("CVE-1-5", "epss_at_least 0.1", False),
    ]


def test_worklist_command_groups_by_upgrade(lake: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cli.main(["--data-dir", str(lake.parent), "worklist", "web"])
    text = capsys.readouterr().out

    assert "As of 2026-12-03 00:00 UTC" in text
    # Three CVEs, one of them without a fix. 6.0.0 clears the other two.
    assert "| 1 | flask-cors | 4.0.2 | 6.0.0 | 3 | 1 | 2026-11-23 | Exploited |" in text
    assert "| 2 | pillow | 10.0.0 | 10.0.1 | 1 | 0 | 2027-01-30 | Likely |" in text
    assert "GHSA-6" in text, "an advisory without a CVE is listed, not dropped"


def test_no_leak_the_first_day_is_the_same_without_the_second(lake: Path, tmp_path: Path) -> None:
    past = tmp_path / "lake.duckdb"
    truncate_lake(lake, past, datetime(2026, 12, 2, tzinfo=UTC))
    dbt.run(past, "run", *WITHOUT_BACKTEST, artifacts=tmp_path)

    assert deadlines(past, "2026-12-02") == deadlines(lake, "2026-12-02")


def test_unknown_asset_is_a_clear_error(lake: Path) -> None:
    with pytest.raises(SystemExit, match=r"no worklist for 'nope'.*assets\.yml.*matched"):
        cli.main(["--data-dir", str(lake.parent), "worklist", "nope"])
