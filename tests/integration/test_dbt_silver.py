"""Raw files to silver, through the real CLI and a real dbt build."""

import gzip
import json
import os
import subprocess
from compression import zstd
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest

from vulnlake import cli
from vulnlake.raw_store import RawStore

REPO = Path(__file__).parents[2]
START = datetime(2026, 12, 1, 18, tzinfo=UTC)


def item(cve: str, **changes: Any) -> dict[str, Any]:
    return {
        "cveID": cve,
        "vendorProject": "v",
        "product": "p",
        "vulnerabilityName": "n",
        "dateAdded": "2026-12-01",
        "shortDescription": "d",
        "requiredAction": "a",
        "dueDate": "2026-12-04",
        "knownRansomwareCampaignUse": "Unknown",
        "cwes": ["CWE-79"],
    } | changes


def cve_record(cve: str, score: float, exploitation: str | None = None) -> dict[str, Any]:
    options = [{"Exploitation": exploitation}, {"Automatable": "no"}, {"Technical Impact": "total"}]
    ssvc = {"other": {"type": "ssvc", "content": {"options": options}}}
    return {
        "cveMetadata": {"cveId": cve, "state": "PUBLISHED"},
        "containers": {
            "cna": {"metrics": [{"cvssV3_1": {"baseScore": score}}]},
            "adp": [
                {
                    "providerMetadata": {"shortName": "CISA-ADP"},
                    "metrics": [ssvc] if exploitation else [],
                }
            ],
        },
    }


def save_cve_changes(data: Path, changes: list[tuple[datetime, dict[str, Any]]]) -> None:
    lines = [
        json.dumps(
            {
                "commit": f"c{n}",
                "committed_at": when.isoformat(),
                "path": "p",
                "blob": f"b{n}",
                "record": json.dumps(record),
            }
        )
        for n, (when, record) in enumerate(changes)
    ]
    last = changes[-1][0]
    RawStore(data / "raw").save(
        source="cve",
        source_version="c-last",
        source_date=last.date(),
        run_id="run-1",
        filename="c-last.jsonl.zst",
        content=zstd.compress("\n".join(lines).encode()),
        known_at=last,
        fetched_at=last,
    )


@pytest.fixture(scope="module")
def lake(tmp_path_factory: pytest.TempPathFactory) -> Path:
    data = tmp_path_factory.mktemp("data")
    stays, flips, leaves = "CVE-1-1", "CVE-2023-20867", "CVE-1-3"
    snapshots = [
        [item(stays), item(flips), item(leaves)],
        [item(stays), item(flips, knownRansomwareCampaignUse="Known"), item(leaves)],
        [item(stays), item(flips, knownRansomwareCampaignUse="Known")],
        [item(stays), item(flips, knownRansomwareCampaignUse="Known"), item(leaves)],
    ]
    for n, items in enumerate(snapshots):
        when = START + timedelta(days=n)
        RawStore(data / "raw").save(
            source="kev",
            source_version=f"commit-{n}",
            source_date=when.date(),
            run_id="run-1",
            filename=f"{n}.json",
            content=json.dumps({"vulnerabilities": items}).encode(),
            known_at=when,
            fetched_at=when,
        )
    for n, model in enumerate(["v2025.03.14", "v2026.06.15"]):
        noon = datetime(2026, 6, 14 + n, 12, tzinfo=UTC)
        text = f"#model_version:{model},score_date:{noon:%Y-%m-%dT%H:%M:%SZ}\n"
        RawStore(data / "raw").save(
            source="epss",
            source_version=f"{noon:%Y-%m-%d}",
            source_date=noon.date(),
            run_id="run-1",
            filename=f"epss_scores-{noon:%Y-%m-%d}.csv.gz",
            content=gzip.compress(f"{text}cve,epss,percentile\nCVE-1-1,0.1,0.5\n".encode()),
            known_at=noon,
            fetched_at=noon,
        )
    ssvc_added = START + timedelta(days=2)
    save_cve_changes(
        data,
        [
            (START, cve_record("CVE-1-1", 9.8)),
            (START, cve_record("CVE-1-3", 5.0)),
            (START, cve_record("CVE-2023-20867", 3.9)),
            (START + timedelta(days=1), cve_record("CVE-1-1", 9.8)),  # nothing we track changed
            (ssvc_added, cve_record("CVE-1-1", 9.8, exploitation="active")),
        ],
    )
    cli.main(["--data-dir", str(data), "load"])
    dbt(data, "build")
    return data / "lake.duckdb"


def dbt(data: Path, *args: str) -> str:
    folders = ["--target-path", str(data / "target"), "--log-path", str(data / "logs")]
    result = subprocess.run(
        ["dbt", *args, "--project-dir", "dbt", "--profiles-dir", "dbt", *folders],
        cwd=REPO,
        env=os.environ | {"VULNLAKE_DUCKDB": str(data / "lake.duckdb")},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def history(lake: Path, cve: str) -> list[tuple[Any, ...]]:
    with duckdb.connect(str(lake), read_only=True) as connection:
        return connection.execute(
            """
            select cast(valid_from at time zone 'UTC' as date),
                   cast(valid_to at time zone 'UTC' as date),
                   is_current, is_listed, ransomware_use
            from silver.kev_history where cve_id = ? order by valid_from
            """,
            [cve],
        ).fetchall()


def day(n: int) -> date:
    return (START + timedelta(days=n)).date()


def test_entry_that_never_changes_has_one_current_version(lake: Path) -> None:
    assert history(lake, "CVE-1-1") == [(day(0), None, True, True, "Unknown")]


def test_ransomware_flip_closes_one_version_and_opens_another(lake: Path) -> None:
    assert history(lake, "CVE-2023-20867") == [
        (day(0), day(1), False, True, "Unknown"),
        (day(1), None, True, True, "Known"),
    ]


def test_removal_and_relisting_are_both_recorded(lake: Path) -> None:
    assert history(lake, "CVE-1-3") == [
        (day(0), day(2), False, True, "Unknown"),
        (day(2), day(3), False, False, None),
        (day(3), None, True, True, "Unknown"),
    ]


def test_milestone_1_proof_query_finds_the_model_switch_and_the_flip(lake: Path) -> None:
    output = dbt(lake.parent, "show", "--select", "m1_proof", "--output", "json")

    rows = json.loads(output[output.index("{") :])["show"]
    assert [
        (row["event"], row["event_date"][:10], row["before"], row["after"]) for row in rows
    ] == [
        ("EPSS model switch", "2026-06-15", "v2025.03.14", "v2026.06.15"),
        ("KEV ransomware flip", "2026-12-02", "Unknown", "Known"),
    ]


def query(lake: Path, sql: str) -> list[tuple[Any, ...]]:
    with duckdb.connect(str(lake), read_only=True) as connection:
        connection.execute("set TimeZone = 'UTC'")
        return connection.execute(sql).fetchall()


def test_cve_history_adds_a_version_only_when_a_tracked_value_changes(lake: Path) -> None:
    rows = query(
        lake,
        """
        select cast(valid_from as date), is_current, cvss_score, ssvc_exploitation
        from silver.cve_history where cve_id = 'CVE-1-1' order by valid_from
        """,
    )
    assert rows == [(day(0), False, 9.8, None), (day(2), True, 9.8, "active")]


def test_dim_cve_has_one_current_row_per_cve(lake: Path) -> None:
    rows = query(lake, "select cve_id, ssvc_exploitation from silver.dim_cve order by 1")
    assert rows == [("CVE-1-1", "active"), ("CVE-1-3", None), ("CVE-2023-20867", None)]


def known_as_of(data: Path, cutoff: datetime) -> list[dict[str, Any]]:
    variables = json.dumps({"as_of": f"{cutoff:%Y-%m-%d %H:%M:%S}"})
    show = ["show", "--select", "known_as_of", "--output", "json", "--limit", "-1"]
    output = dbt(data, *show, "--vars", variables)
    rows: list[dict[str, Any]] = json.loads(output[output.index("{") :])["show"]
    return rows


def test_known_as_of_returns_the_state_just_before_the_cutoff(lake: Path) -> None:
    cutoff = START + timedelta(days=2)  # the moment SSVC was added and CVE-1-3 was removed

    before = {row["cve_id"]: row for row in known_as_of(lake.parent, cutoff)}

    assert before["CVE-1-1"]["ssvc_exploitation"] is None
    assert before["CVE-1-3"]["in_kev"] is True
    assert before["CVE-2023-20867"]["kev_ransomware_use"] == "Known"
    assert before["CVE-1-1"]["epss_score_date"][:10] == "2026-06-15"

    after = {row["cve_id"]: row for row in known_as_of(lake.parent, cutoff + timedelta(seconds=1))}
    assert after["CVE-1-1"]["ssvc_exploitation"] == "active"
    assert after["CVE-1-3"]["in_kev"] is False


@pytest.mark.parametrize("days", [1, 2, 3])
def test_no_leak_deleting_everything_from_the_cutoff_on_changes_nothing(
    lake: Path, tmp_path: Path, days: int
) -> None:
    cutoff = START + timedelta(days=days)
    truncate_bronze(lake, tmp_path / "lake.duckdb", cutoff)
    dbt(tmp_path, "run")

    expected = known_as_of(lake.parent, cutoff)
    assert expected
    assert known_as_of(tmp_path, cutoff) == expected


def truncate_bronze(source: Path, target: Path, cutoff: datetime) -> None:
    """A lake that holds only what was public before the cutoff."""
    with duckdb.connect(str(target)) as connection:
        connection.execute("install iceberg; load iceberg")
        connection.execute(f"attach '{source}' as full_lake (read_only)")
        connection.execute("create schema bronze")
        for table in ("kev_snapshot", "epss_daily", "cve_change"):
            connection.execute(
                f"create table bronze.{table} as select * from full_lake.bronze.{table} "
                "where known_at < ?",
                [cutoff],
            )
