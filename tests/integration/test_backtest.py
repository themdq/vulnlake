"""The backtest on a set small enough to check by hand.

Everything new is listed on 2026-07-02, so the cutoff is that midnight and the EPSS scores
that count are from 07-01. Several cases would be "caught" only by looking past the cutoff.
"""

import json
from collections.abc import Iterator, Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from shutil import copyfile
from typing import Any

import duckdb
import pyarrow as pa
import pytest

from vulnlake import cli, dbt
from vulnlake.backtest import ReportRefusedError, read_results, summary, write_report
from vulnlake.lake.tables import CVE_CHANGE, EPSS_DAILY, KEV_SNAPSHOT, TableDefinition
from vulnlake.raw_store import RawStore

FOREVER = datetime.max.replace(tzinfo=UTC)
EARLY = datetime(2026, 6, 14, 4, tzinfo=UTC)
type Row = dict[str, Any]


def at(day: int, hour: int) -> datetime:
    return datetime(2026, 7, day, hour, tzinfo=UTC)


def cve(cve_id: str, known_at: datetime = EARLY, **values: Any) -> Row:
    return {"cve_id": cve_id, "known_at": known_at, "state": "PUBLISHED"} | values


CVES = [
    cve("CVE-1-1", ssvc_exploitation="active", cvss_score=5.0),
    cve("CVE-1-2"),
    cve("CVE-1-3"),
    cve("CVE-1-4", ssvc_exploitation="poc", ssvc_automatable="yes"),
    cve("CVE-1-5", ssvc_exploitation="poc", ssvc_automatable="no", cvss_score=9.8),
    cve("CVE-1-6", ssvc_exploitation="none"),
    cve("CVE-1-6", at(2, 5), ssvc_exploitation="active"),  # five hours too late
    cve("CVE-1-7", at(2, 10)),  # published on the day it was listed
    cve("CVE-1-8"),
    cve("CVE-1-9"),
    cve("CVE-1-10"),
    cve("CVE-1-11"),
    cve("CVE-1-12", cvss_score=9.0),  # never listed
    cve("CVE-1-13", state="REJECTED", cvss_score=10.0),  # not in the population
]
# cve: score on 07-01, score on 07-02
EPSS: dict[str, tuple[float, float]] = {
    "CVE-1-1": (0.01, 0.01),
    "CVE-1-2": (0.10, 0.10),
    "CVE-1-3": (0.09, 0.90),  # jumped only after listing
    "CVE-1-9": (0.01, 0.50),
    "CVE-1-10": (0.20, 0.20),
}
OLD = ["CVE-1-11"]
NEW = [f"CVE-1-{n}" for n in (1, 2, 3, 4, 5, 6, 7, 8, 10)]
KEV = [
    (datetime(2026, 6, 10, tzinfo=UTC), OLD),
    (at(2, 18), OLD + NEW),
    (at(3, 2), [*OLD, *NEW, "CVE-1-9"]),  # dated 07-02 but committed after midnight
    (at(4, 18), [*OLD, *NEW[:-1], "CVE-1-9"]),  # CISA removes CVE-1-10
]
EXPECTED_SIGNAL = {
    "CVE-1-1": ("Exploited", "caught"),
    "CVE-1-2": ("Likely", "caught"),
    "CVE-1-3": ("Backlog", "missed"),
    "CVE-1-4": ("Likely", "caught"),
    "CVE-1-5": ("Severe", "missed"),
    "CVE-1-6": ("Backlog", "missed"),
    "CVE-1-7": (None, "not_published"),
    "CVE-1-8": ("Backlog", "missed"),
    "CVE-1-9": ("Backlog", "missed"),
    "CVE-1-10": ("Likely", "caught"),
}
BASELINES = [
    ("cvss_critical", {"CVE-1-5"}),
    ("epss_only", {"CVE-1-2", "CVE-1-10"}),
    ("ssvc_only", {"CVE-1-1", "CVE-1-4"}),
]
SSVC_AS_OF = (("2026-07-02", "none"), ("2026-07-03", "active"))  # of CVE-1-6
MODELS = ("--select", "+backtest_event", "+backtest_workload")


def bronze(cutoff: datetime = FOREVER) -> Iterator[tuple[TableDefinition, pa.Table]]:
    """Bronze with only the rows public before the cutoff."""
    filler = {"run_id": "r", "source_version": "s", "commit_sha": "c", "record_blob": "b"}
    text = dict.fromkeys(
        ["vendor_project", "product", "vulnerability_name", "short_description", "required_action"],
        "x",
    )
    kev_rows = [
        text
        | {
            "cve_id": cve_id,
            "commit_sha": f"k{n}",
            "known_at": when,
            "date_added": date(2026, 6, 10) if cve_id in OLD else date(2026, 7, 2),
            "due_date": date(2026, 7, 5),
            "ransomware_use": "Unknown",
            "run_id": "r",
        }
        for n, (when, cves) in enumerate(KEV)
        for cve_id in cves
    ]
    epss_rows = [
        {
            "score_date": date(2026, 7, day),
            "cve_id": cve_id,
            "epss": scores[min(day, 2) - 1],
            "model_version": "v2026.06.15",
            "known_at": at(day, 12),
            "run_id": "r",
        }
        for day in (1, 2, 3, 4)
        for cve_id, scores in EPSS.items()
    ]
    tables: list[tuple[TableDefinition, list[Row]]] = [
        (CVE_CHANGE, [filler | row for row in CVES]),
        (KEV_SNAPSHOT, kev_rows),
        (EPSS_DAILY, epss_rows),
    ]
    for definition, rows in tables:
        kept = [row for row in rows if row["known_at"] < cutoff]
        yield definition, pa.Table.from_pylist(kept, schema=definition.schema)


def build_lake(folder: Path, cutoff: datetime = FOREVER) -> Path:
    folder.mkdir(exist_ok=True)
    with duckdb.connect(str(folder / "lake.duckdb")) as connection:
        connection.execute("create schema bronze")
        for definition, rows in bronze(cutoff):
            connection.register("rows", rows)
            connection.execute(f"create table {definition.name} as select * from rows")
    # A data test compares KEV with dim_cve, which the backtest itself does not read.
    dbt.run(folder / "lake.duckdb", "build", *MODELS, "dim_cve", artifacts=folder)
    return folder / "lake.duckdb"


@pytest.fixture(scope="module")
def lake(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_lake(tmp_path_factory.mktemp("backtest"))


def query(lake: Path, sql: str) -> list[tuple[Any, ...]]:
    with duckdb.connect(str(lake), read_only=True) as connection:
        connection.execute("set TimeZone = 'UTC'")
        return connection.execute(sql).fetchall()


def test_every_hand_worked_case_gets_the_expected_tier_and_outcome(lake: Path) -> None:
    rows = query(
        lake, "select cve_id, tier, outcome from gold.backtest_event where rule_name = 'signal'"
    )
    assert {cve_id: (tier, outcome) for cve_id, tier, outcome in rows} == EXPECTED_SIGNAL


@pytest.mark.parametrize(("rule", "caught"), BASELINES)
def test_baselines_catch_only_what_their_one_source_shows(
    lake: Path, rule: str, caught: set[str]
) -> None:
    rows = query(
        lake,
        f"select cve_id from gold.backtest_event where rule_name = '{rule}' and outcome = 'caught'",
    )
    assert {cve_id for (cve_id,) in rows} == caught


def test_workload_counts_published_cves_not_yet_in_kev(lake: Path) -> None:
    rows = query(
        lake,
        """
        select rule_name, flagged_count, total_count from gold.backtest_workload
        where as_of_date = date '2026-07-02' order by 1
        """,
    )
    assert rows == [
        ("cvss_critical", 2, 10),
        ("epss_only", 2, 10),
        ("signal", 4, 10),
        ("ssvc_only", 2, 10),
    ]


def test_listed_cves_leave_the_workload_and_removed_ones_return(lake: Path) -> None:
    rows = query(
        lake,
        """
        select as_of_date, total_count from gold.backtest_workload
        where rule_name = 'signal' and as_of_date >= date '2026-07-03' order by 1
        """,
    )
    assert rows == [
        (date(2026, 7, 3), 2),  # CVE-1-9 is not public as a KEV entry yet, and CVE-1-12
        (date(2026, 7, 4), 1),
        (date(2026, 7, 5), 2),  # CVE-1-10 is back
    ]


def test_no_leak_results_do_not_change_when_the_future_is_deleted(
    lake: Path, tmp_path: Path
) -> None:
    """Keep the listing itself, but nothing public after it."""
    truncated = build_lake(tmp_path / "past", cutoff=at(3, 3))

    events = "select * from gold.backtest_event order by rule_name, cve_id"
    assert query(truncated, events) == query(lake, events)
    workload = (
        "select * from gold.backtest_workload where as_of_date <= date '2026-07-03' order by 1, 2"
    )
    assert query(truncated, workload) == query(lake, workload)


def test_unknown_condition_in_the_rules_file_stops_the_build(tmp_path: Path) -> None:
    rules = dbt.load_rules()
    rules["baselines"]["typo"] = [{"epss_atleast": 0.1}]

    with pytest.raises(dbt.DbtError, match="epss_atleast"):
        dbt.run(tmp_path / "lake.duckdb", "compile", rules=rules, artifacts=tmp_path)


def save_inputs(lake: Path, folder: Path, not_loaded: Sequence[str] = ()) -> Path:
    """One raw file per source, and a copy of the lake that has loaded all but some."""
    entries = [
        RawStore(folder / "raw").save(
            source=source,
            source_version=f"{source}-1",
            source_date=date(2026, 7, 1),
            run_id="r",
            filename="f",
            content=b"x",
            known_at=at(1, 12),
            fetched_at=at(1, 12),
        )
        for source in ("kev", "cve", "epss")
    ]
    copyfile(lake, folder / "loaded.duckdb")
    with duckdb.connect(str(folder / "loaded.duckdb")) as connection:
        connection.execute("create schema ops; create table ops.manifest (path text)")
        for entry in entries:
            if entry.source not in not_loaded:
                connection.execute("insert into ops.manifest values (?)", [entry.path])
    return folder / "loaded.duckdb"


def test_report_and_inputs_are_written_from_the_tables(lake: Path, tmp_path: Path) -> None:
    loaded = save_inputs(lake, tmp_path)

    report = write_report(
        loaded, tmp_path / "raw", tmp_path / "out", rules=dbt.load_rules(), last=date(2026, 7, 5)
    )

    text = report.read_text(encoding="utf-8")
    assert "| signal | 4 of 9 | 44.4% |" in text
    assert "1 more were not published" in text
    write_report(
        loaded, tmp_path / "raw", tmp_path / "out", rules=dbt.load_rules(), last=date(2026, 7, 2)
    )
    assert "| signal | 4 of 8 | 50.0% |" in report.read_text(encoding="utf-8")
    assert "kev,2026-07-01,kev-1" in (tmp_path / "out" / "v1-inputs.csv").read_text("utf-8")


@pytest.mark.parametrize("not_loaded", [["kev"], ["cve"], ["epss"], ["kev", "epss"]])
def test_report_refuses_inputs_that_the_lake_has_not_loaded(
    lake: Path, tmp_path: Path, not_loaded: list[str]
) -> None:
    database = save_inputs(lake, tmp_path, not_loaded)

    with pytest.raises(ReportRefusedError, match=rf"not loaded: {', '.join(not_loaded)}\."):
        write_report(
            database,
            tmp_path / "raw",
            tmp_path / "out",
            rules=dbt.load_rules(),
            last=date(2026, 7, 5),
        )

    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("zone", ["UTC", "America/New_York", "Asia/Tokyo"])
@pytest.mark.parametrize(("known_through", "judged"), [(2, 8), (3, 9)])
def test_a_listing_counts_only_once_its_commit_is_public(
    lake: Path, zone: str, known_through: int, judged: int
) -> None:
    """CVE-1-9 is dated 07-02, but its commit came two hours after that day ended."""
    listed = date(2026, 7, 2)
    with duckdb.connect(str(lake), read_only=True) as connection:
        connection.execute(f"set TimeZone = '{zone}'")
        results = read_results(
            connection, listed, listed, known_through=date(2026, 7, known_through)
        )
    assert {result.rule: result.judged for result in results} == {
        rule: judged for rule in ("signal", "cvss_critical", "epss_only", "ssvc_only")
    }


@pytest.mark.parametrize(("last", "judged"), [(2, 8), (5, 9)])
def test_a_late_commit_counts_in_its_period_once_the_run_has_passed_it(
    lake: Path, last: int, judged: int
) -> None:
    rules = dbt.load_rules()
    rules["backtest"] |= {
        "exploratory_until": date(2026, 7, 2),
        "final_from": date(2026, 7, 3),
    }
    with duckdb.connect(str(lake), read_only=True) as connection:
        exploratory, _ = summary(connection, rules, date(2026, 7, last))["periods"]
    (signal,) = [result for result in exploratory["results"] if result["rule"] == "signal"]
    assert signal["caught"] + signal["missed"] == judged


@pytest.fixture
def lake_with_gap(lake: Path, tmp_path: Path) -> Path:
    """Without the EPSS file that the listings of 07-02 are judged with."""
    copyfile(lake, tmp_path / "lake.duckdb")
    with duckdb.connect(str(tmp_path / "lake.duckdb")) as connection:
        connection.execute("delete from gold.backtest_workload where as_of_date = '2026-07-02'")
    return tmp_path / "lake.duckdb"


def test_report_refuses_a_listing_on_a_day_without_epss(
    lake_with_gap: Path, tmp_path: Path
) -> None:
    with pytest.raises(ReportRefusedError, match=r"2026-07-02.*person must decide"):
        write_report(
            lake_with_gap,
            tmp_path / "raw",
            tmp_path / "out",
            rules=dbt.load_rules(),
            last=date(2026, 7, 5),
        )

    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(("last", "days"), [(1, []), (5, ["2026-07-02"])])
def test_summary_names_days_without_epss_but_still_counts_them(
    lake_with_gap: Path, last: int, days: list[str]
) -> None:
    with duckdb.connect(str(lake_with_gap), read_only=True) as connection:
        found = summary(connection, dbt.load_rules(), date(2026, 7, last))
    assert found["days_without_epss"] == days
    if days:
        (signal,) = [r for r in found["periods"][0]["results"] if r["rule"] == "signal"]
        assert (signal["caught"], signal["missed"]) == (4, 5)


def test_as_of_command_answers_for_one_cve_and_date(
    lake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for day, exploitation in SSVC_AS_OF:
        cli.main(["--data-dir", str(lake.parent), "as-of", day, "CVE-1-6"])
        (row,) = json.loads(capsys.readouterr().out)
        assert (row["cve_id"], row["ssvc_exploitation"]) == ("CVE-1-6", exploitation)
