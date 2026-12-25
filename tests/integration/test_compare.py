"""`vulnlake compare` on two small lakes: a DuckDB file and moto's Glue."""

import hashlib
from collections.abc import Callable
from pathlib import Path
from shutil import copyfile
from typing import Any

import boto3
import duckdb
import pyarrow as pa
import pytest
from pyiceberg.table import Table

from tests.aws import BUCKET, REGION
from tests.integration import test_aws_lake
from tests.integration.test_backtest import build_lake
from tests.lake import item, save_epss, save_kev
from vulnlake import cli
from vulnlake.compare import _comparable
from vulnlake.lake.catalog import glue_catalog
from vulnlake.lake.tables import EPSS_DAILY
from vulnlake.remote_raw import RemoteRaw

aws = test_aws_lake.aws

type Compare = Callable[[], tuple[int, str]]


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Every kind of table, with lists and nulls in it."""
    database = build_lake(tmp_path_factory.mktemp("compare"))
    change(database, "update bronze.kev_snapshot set cwes = ['CWE-1', 'CWE-2']")
    return database


@pytest.fixture
def local(built: Path, tmp_path: Path) -> Path:
    data = tmp_path / "data"
    data.mkdir()
    copyfile(built, data / "lake.duckdb")
    return data / "lake.duckdb"


@pytest.fixture
def lakes(aws: None, local: Path) -> Path:
    """The local lake, after its tables were copied to AWS. Tests then change the local one."""
    with duckdb.connect(str(local), read_only=True) as connection:
        connection.execute("set TimeZone = 'UTC'")
        tables = connection.execute(
            "select table_schema, table_name from information_schema.tables "
            "where table_type = 'BASE TABLE'"
        ).fetchall()
        with glue_catalog(BUCKET, REGION) as catalog:
            for schema, name in tables:
                rows = connection.sql(f"from {schema}.{name}").to_arrow_table()
                if f"{schema}.{name}" == EPSS_DAILY.name:
                    EPSS_DAILY.ensure(catalog).append(rows.cast(EPSS_DAILY.schema))
                else:
                    catalog.create_table((schema, name), schema=rows.schema).append(rows)
    return local


@pytest.fixture
def compare(local: Path, capsys: pytest.CaptureFixture[str]) -> Compare:
    """Run the command. Returns its exit code and everything it printed."""

    def run() -> tuple[int, str]:
        capsys.readouterr()
        code = 0
        message = ""
        try:
            cli.main(["--data-dir", str(local.parent), "compare"])
        except SystemExit as stop:
            code = stop.code if isinstance(stop.code, int) else 1
            message = "" if isinstance(stop.code, int) else str(stop.code)
        return code, capsys.readouterr().out + message

    return run


def change(database: Path, sql: str) -> None:
    with duckdb.connect(str(database)) as connection:
        connection.execute("set TimeZone = 'UTC'")
        connection.execute(sql)


def test_equal_lakes_pass_and_nothing_is_written(lakes: Path, compare: Compare) -> None:
    def state() -> tuple[Any, ...]:
        objects = boto3.client("s3").list_objects_v2(Bucket=BUCKET)["Contents"]
        return (
            hashlib.sha256(lakes.read_bytes()).hexdigest(),
            sorted(path.name for path in lakes.parent.rglob("*")),
            [(found["Key"], found["ETag"]) for found in objects],
        )

    before = state()

    code, output = compare()

    assert code == 0, output
    assert "bronze.epss_daily: 20 local, 20 AWS, 0 only local, 0 only AWS\n" in output
    for table in ("bronze.kev_snapshot", "silver.kev_history", "gold.backtest_event"):
        assert f"{table}: " in output
    assert "silver.dim_cve" not in output, "a view is covered by its source"
    assert state() == before


def test_the_backtest_of_each_side_is_printed_with_interval_and_workload(
    lakes: Path, compare: Compare
) -> None:
    _, output = compare()

    line = "signal: caught 4 of 9 (44.4%, 95% interval 18.9% to 73.3%), 1 flagged per day"
    assert output.count(line) == 2
    assert "backtest, local" in output
    assert "backtest, AWS" in output
    assert "KEV listing is not first exploitation" in output


def test_each_backtest_comes_from_its_own_side(lakes: Path, compare: Compare) -> None:
    change(
        lakes,
        "update gold.backtest_event set outcome = 'missed' "
        "where rule_name = 'signal' and cve_id = 'CVE-1-1'",
    )

    code, output = compare()

    assert code == 1
    local, remote = output.split("backtest, local")[1].split("backtest, AWS")
    assert "signal: caught 3 of 9" in local
    assert "signal: caught 4 of 9" in remote


def test_days_judged_without_epss_are_named(lakes: Path, compare: Compare) -> None:
    change(lakes, "delete from gold.backtest_workload where as_of_date = '2026-07-02'")

    _, output = compare()

    local, remote = output.split("backtest, local")[1].split("backtest, AWS")
    assert "without EPSS scores: 2026-07-02" in local
    assert "without EPSS scores" not in remote


@pytest.mark.parametrize(
    ("sql", "counts"),
    [
        pytest.param(
            "update bronze.cve_change set cvss_score = 9.1 where cve_id = 'CVE-1-12'",
            "bronze.cve_change: 14 local, 14 AWS, 1 only local, 1 only AWS",
            id="changed value",
        ),
        pytest.param(
            "update bronze.cve_change set cvss_score = null where cve_id = 'CVE-1-12'",
            "bronze.cve_change: 14 local, 14 AWS, 1 only local, 1 only AWS",
            id="null against a value",
        ),
        pytest.param(
            "update bronze.epss_daily set epss = epss + 1e-15 "
            "where cve_id = 'CVE-1-1' and score_date = '2026-07-02'",
            "bronze.epss_daily: 20 local, 20 AWS, 1 only local, 1 only AWS",
            id="tiny change, not rounded away",
        ),
        pytest.param(
            "delete from bronze.cve_change where cve_id = 'CVE-1-12'",
            "bronze.cve_change: 13 local, 14 AWS, 0 only local, 1 only AWS",
            id="missing row",
        ),
        pytest.param(
            "insert into bronze.cve_change from bronze.cve_change where cve_id = 'CVE-1-12'",
            "bronze.cve_change: 15 local, 14 AWS, 1 only local, 0 only AWS",
            id="duplicated row",
        ),
        pytest.param(
            "update bronze.kev_snapshot set cwes = ['CWE-2', 'CWE-1'] where commit_sha = 'k0'",
            "bronze.kev_snapshot: 32 local, 32 AWS, 1 only local, 1 only AWS",
            id="list in another order",
        ),
        pytest.param(
            "insert into bronze.epss_daily "
            "select * replace (date '2026-09-30' as score_date) from bronze.epss_daily limit 1",
            "bronze.epss_daily: 21 local, 20 AWS, 1 only local, 0 only AWS",
            id="month only in the local lake",
        ),
        pytest.param(
            "delete from bronze.epss_daily",
            "bronze.epss_daily: 0 local, 20 AWS, 0 only local, 20 only AWS",
            id="month only on AWS",
        ),
    ],
)
def test_a_difference_fails(lakes: Path, compare: Compare, sql: str, counts: str) -> None:
    change(lakes, sql)

    code, output = compare()

    assert code == 1
    assert f"{counts}\n" in output


def test_a_duplicate_on_aws_is_found_too(lakes: Path, compare: Compare) -> None:
    with glue_catalog(BUCKET, REGION) as catalog:
        table = catalog.load_table("gold.backtest_workload")
        table.append(table.scan().to_arrow().slice(0, 1))

    code, output = compare()

    assert code == 1
    assert "gold.backtest_workload: 16 local, 17 AWS, 0 only local, 1 only AWS\n" in output


def test_at_most_five_differing_rows_are_shown_for_each_table(
    lakes: Path, compare: Compare
) -> None:
    change(lakes, "update bronze.epss_daily set epss = 0.77")
    change(lakes, "update bronze.cve_change set state = 'X' where cve_id = 'CVE-1-12'")

    _, output = compare()

    tables = output.split("bronze.epss_daily: ")
    epss = tables[1].split("\nbronze.")[0].splitlines()[1:]
    assert len(epss) == 5
    # The two versions of one row are next to each other.
    assert epss[0].startswith("  only ")
    assert {line.split(":")[0].strip() for line in epss[:2]} == {"only local", "only AWS"}
    changed = [line for line in output.splitlines() if "CVE-1-12" in line]
    assert len(changed) == 2
    assert any("X" in line and line.startswith("  only local: ") for line in changed)


def test_column_order_and_equivalent_types_do_not_matter(lakes: Path, compare: Compare) -> None:
    change(
        lakes,
        """
        create or replace table gold.backtest_workload as
        select
            cast(total_count as integer) as total_count,
            * exclude (total_count)
        from gold.backtest_workload;
        create or replace table bronze.cve_change as
        select * replace (cast(known_at as timestamp) as known_at) from bronze.cve_change
        """,
    )

    code, output = compare()

    assert code == 0, output


@pytest.mark.parametrize(
    ("sql", "problem"),
    [
        ("add column extra integer", "columns only local: extra"),
        ("drop column notes", "columns only AWS: notes"),
    ],
)
def test_a_column_on_one_side_fails(lakes: Path, compare: Compare, sql: str, problem: str) -> None:
    change(lakes, f"alter table bronze.kev_snapshot {sql}")

    code, output = compare()

    assert code == 1
    assert "bronze.kev_snapshot: 32 local, 32 AWS, 0 only local, 0 only AWS\n" in output
    assert f"  {problem}\n" in output


def test_a_type_that_could_hide_a_difference_fails(lakes: Path, compare: Compare) -> None:
    """As doubles, 9007199254740993 and 9007199254740992 are equal."""
    with glue_catalog(BUCKET, REGION) as catalog:
        table = catalog.load_table("gold.backtest_workload")
        row = table.scan().to_arrow().slice(0, 1).to_pylist()[0]
        row["total_count"] = 9007199254740993
        table.overwrite(pa.Table.from_pylist([row], schema=table.schema().as_arrow()))
    change(
        lakes,
        f"""
        create or replace table gold.backtest_workload as
        select * replace (cast(9007199254740992 as double) as total_count)
        from gold.backtest_workload
        where rule_name = '{row["rule_name"]}' and as_of_date = '{row["as_of_date"]}'
        """,
    )

    code, output = compare()

    assert code == 1
    assert "  column total_count: DOUBLE local, BIGINT AWS\n" in output


@pytest.mark.parametrize(
    ("local_type", "aws_type", "comparable"),
    [
        ("VARCHAR", "VARCHAR", True),
        ("INTEGER", "BIGINT", True),
        ("DOUBLE", "FLOAT", True),
        ("TIMESTAMP", "TIMESTAMP WITH TIME ZONE", True),
        ("INTEGER[]", "BIGINT[]", True),
        ("BIGINT", "DOUBLE", False),
        ("INTEGER", "FLOAT", False),
        ("DECIMAL(20,20)", "DOUBLE", False),
        ("DATE", "TIMESTAMP", False),
        ("BIGINT", "VARCHAR", False),
        ("BIGINT[]", "DOUBLE[]", False),
        ("VARCHAR[]", "VARCHAR", False),
    ],
)
def test_types_are_comparable_only_if_no_value_changes(
    local_type: str, aws_type: str, comparable: bool
) -> None:
    assert _comparable(local_type, aws_type) is comparable
    assert _comparable(aws_type, local_type) is comparable


def test_columns_are_compared_even_if_epss_is_empty_on_both_sides(
    lakes: Path, compare: Compare
) -> None:
    change(lakes, "delete from bronze.epss_daily")
    change(lakes, "alter table bronze.epss_daily add column extra integer")
    with glue_catalog(BUCKET, REGION) as catalog:
        catalog.load_table("bronze.epss_daily").delete()

    code, output = compare()

    assert code == 1
    assert "bronze.epss_daily: 0 local, 0 AWS, 0 only local, 0 only AWS\n" in output
    assert "  columns only local: extra\n" in output


def add_to_glue(schema: str, name: str, kind: str) -> None:
    table: Any = {"Name": name, "TableType": kind}
    boto3.client("glue").create_table(DatabaseName=schema, TableInput=table)


def test_a_table_on_aws_that_is_not_iceberg_fails(lakes: Path, compare: Compare) -> None:
    change(lakes, "create table gold.hive_on_aws as select 1 as n")
    add_to_glue("gold", "hive_on_aws", "EXTERNAL_TABLE")
    add_to_glue("silver", "stray", "EXTERNAL_TABLE")
    add_to_glue("silver", "dim_cve", "VIRTUAL_VIEW")

    code, output = compare()

    assert code == 1
    assert "silver.stray: only on AWS\n" in output
    assert "gold.hive_on_aws: not an Iceberg table on AWS\n" in output
    assert "dim_cve" not in output


def test_a_table_on_one_side_fails_by_name(lakes: Path, compare: Compare) -> None:
    change(lakes, "create table gold.only_here as select 1 as n")
    change(lakes, "drop table silver.kev_history")

    code, output = compare()

    assert code == 1
    assert "gold.only_here: only in the local lake\n" in output
    assert "silver.kev_history: only on AWS\n" in output


def test_a_missing_backtest_table_fails_without_a_crash(lakes: Path, compare: Compare) -> None:
    with glue_catalog(BUCKET, REGION) as catalog:
        catalog.drop_table("gold.backtest_event")

    code, output = compare()

    assert code == 1
    assert "gold.backtest_event: only in the local lake\n" in output
    assert "backtest: not compared" in output
    assert "backtest_event does not exist" in output


def test_a_missing_backtest_column_is_named(lakes: Path, compare: Compare) -> None:
    change(lakes, "alter table gold.backtest_event drop column outcome")

    code, output = compare()

    assert code == 1
    (line,) = [line for line in output.splitlines() if line.startswith("backtest: ")]
    assert "not compared" in line
    assert "local" in line
    assert '"outcome"' in line


def test_two_empty_lakes_do_not_pass(
    aws: None, local: Path, compare: Compare, tmp_path: Path
) -> None:
    local.unlink()
    change(local, "create schema gold")

    code, output = compare()

    assert code == 1
    assert "backtest: not compared" in output


def test_epss_is_read_from_aws_one_month_at_a_time(
    lakes: Path, compare: Compare, monkeypatch: pytest.MonkeyPatch
) -> None:
    change(
        lakes,
        "insert into bronze.epss_daily "
        "select * replace (date '2026-12-31' as score_date) from bronze.epss_daily limit 1",
    )
    scans: list[dict[str, Any]] = []
    scan = Table.scan

    def spy(table: Table, *args: Any, **options: Any) -> Any:
        if table.name()[-1] == "epss_daily":
            scans.append(options)
        return scan(table, *args, **options)

    monkeypatch.setattr(Table, "scan", spy)

    compare()

    months, *rows = scans
    assert months == {"selected_fields": ("score_date",)}
    assert [options["row_filter"] for options in rows] == [
        "score_date >= '2026-07-01' and score_date < '2026-08-01'",
        "score_date >= '2026-12-01' and score_date < '2027-01-01'",
    ]


def test_bronze_views_over_iceberg_are_compared(
    aws: None, tmp_path: Path, local: Path, compare: Compare
) -> None:
    """The real local lake has views in bronze, where the other tests have tables."""
    data = local.parent
    local.unlink()
    noon = test_aws_lake.NOON
    save_kev(data, noon, [item("CVE-1-1")])
    save_epss(data, noon, {"CVE-1-1": 0.2, "CVE-1-2": 0.01})
    test_aws_lake.run(data, "load", lake="local")
    RemoteRaw(BUCKET).push(data / "raw")
    test_aws_lake.run(tmp_path / "hosted", "load")

    _, output = compare()

    assert "bronze.kev_snapshot: 1 local, 1 AWS, 0 only local, 0 only AWS\n" in output
    assert "bronze.epss_daily: 2 local, 2 AWS, 0 only local, 0 only AWS\n" in output
    assert "bronze.osv_match: 0 local, 0 AWS, 0 only local, 0 only AWS\n" in output
    assert "ops.manifest" not in output


@pytest.mark.parametrize(
    ("bucket", "prefix", "lake", "message"),
    [
        ("", "", "local", "compare: set VULNLAKE_BUCKET"),
        (BUCKET, "dev_0123abcd_", "local", "compare: unset VULNLAKE_SCHEMA_PREFIX"),
        (BUCKET, "", "aws", "compare: it always reads both lakes"),
        (BUCKET, "", "local", "compare: no local lake at"),
    ],
)
def test_it_stops_before_reaching_aws(
    bucket: str,
    prefix: str,
    lake: str,
    message: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def reached(*_: object) -> None:
        raise AssertionError("AWS was reached")

    monkeypatch.setattr(cli, "glue_catalog", reached)
    monkeypatch.setenv("VULNLAKE_BUCKET", bucket)
    monkeypatch.setenv("VULNLAKE_SCHEMA_PREFIX", prefix)

    with pytest.raises(SystemExit, match=message):
        cli.main(["--data-dir", str(tmp_path), "--lake", lake, "compare"])

    assert list(tmp_path.iterdir()) == []
