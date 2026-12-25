"""Check that the local lake and the AWS lake hold the same rows. Reads both, changes neither."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING, Any, cast

import duckdb
import pyarrow as pa
from pyiceberg.catalog import Catalog
from pyiceberg.io.pyarrow import ArrowScan, schema_to_pyarrow
from pyiceberg.table import DataScan, Table

from vulnlake import backtest
from vulnlake.lake.tables import EPSS_DAILY

if TYPE_CHECKING:
    from pyiceberg.catalog.glue import GlueCatalog

_SCHEMAS = ("bronze", "silver", "gold")
_MEMORY = "1GB"
"""For DuckDB, which spills to disk above it. One data file in PyArrow comes on top."""
_EXAMPLES = 5
_LOSSLESS = (
    {"TINYINT", "SMALLINT", "INTEGER", "BIGINT"},
    {"FLOAT", "DOUBLE"},
    {
        "TIMESTAMP",
        "TIMESTAMP WITH TIME ZONE",  # the session is in UTC
        "TIMESTAMP_S",
        "TIMESTAMP_MS",
        "TIMESTAMP_NS",
    },
)
"""DuckDB compares two types as their common type. Within a group that changes no value."""


class BacktestError(Exception):
    """The backtest cannot be computed from one of the lakes."""


@dataclass
class TableResult:
    name: str
    local_rows: int = 0
    aws_rows: int = 0
    only_local: int = 0
    only_aws: int = 0
    not_compared: str = ""
    """Why the rows were not compared at all."""
    problem: str = ""
    """What is wrong with the columns."""
    examples: list[str] = field(default_factory=list)

    @property
    def same(self) -> bool:
        return not (self.only_local or self.only_aws or self.not_compared or self.problem)


@contextmanager
def workspace(database: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    """A temporary database, `aws`, for copies of AWS tables. The local lake is `lake` in it."""
    with (
        TemporaryDirectory(prefix="vulnlake-compare-") as folder,
        duckdb.connect(str(Path(folder) / "aws.duckdb")) as connection,
    ):
        connection.execute(f"set memory_limit = '{_MEMORY}'; set temp_directory = '{folder}'")
        connection.execute("install iceberg; load iceberg")
        connection.execute("set TimeZone = 'UTC'; set preserve_insertion_order = false")
        for schema in _SCHEMAS:
            connection.execute(f"create schema {schema}")
        location = str(database).replace("'", "''")
        connection.execute(f"attach '{location}' as lake (read_only)")
        yield connection


def compare_tables(
    connection: duckdb.DuckDBPyConnection, catalog: Catalog
) -> Iterator[TableResult]:
    """Every table of either lake, one at a time. The AWS copies stay in the workspace."""
    local, remote = _local_tables(connection), _aws_tables(catalog)
    for schema, name in sorted(local | remote.keys()):
        result = TableResult(f"{schema}.{name}")
        if (schema, name) not in remote:
            result.not_compared = "only in the local lake"
        elif (schema, name) not in local:
            result.not_compared = "only on AWS"
        elif not remote[schema, name]:
            result.not_compared = "not an Iceberg table on AWS"
        else:
            table = catalog.load_table((schema, name))
            quoted = f'"{schema}"."{name}"'
            columns = _compare_columns(connection, result, quoted, table)
            if result.name == EPSS_DAILY.name:  # too big to hold at once
                for month in _months(connection, quoted, table):
                    _compare_rows(connection, result, quoted, table, columns, month)
            else:
                _compare_rows(connection, result, quoted, table, columns)
        yield result


def _local_tables(connection: duckdb.DuckDBPyConnection) -> set[tuple[str, str]]:
    """Bronze is views over Iceberg. A view after bronze is covered by its source tables."""
    rows = connection.execute(
        """
        select table_schema, table_name from information_schema.tables
        where table_catalog = 'lake'
            and (
                table_schema = 'bronze'
                or (table_schema in ('silver', 'gold') and table_type = 'BASE TABLE')
            )
        """
    ).fetchall()
    return {(schema, name) for schema, name in rows}


def _aws_tables(catalog: Catalog) -> dict[tuple[str, str], bool]:
    """Every table in Glue except views, and whether it is an Iceberg table.

    PyIceberg's own list leaves out the others without a word.
    """
    pages = cast("GlueCatalog", catalog).glue.get_paginator("get_tables")
    return {
        (schema, table["Name"]): table.get("Parameters", {}).get("table_type", "").lower()
        == "iceberg"
        for schema in _SCHEMAS
        if catalog.namespace_exists(schema)
        for page in pages.paginate(DatabaseName=schema)
        for table in page["TableList"]
        if table.get("TableType") != "VIRTUAL_VIEW"
    }


def _months(connection: duckdb.DuckDBPyConnection, quoted: str, table: Table) -> list[str]:
    """A filter for each month that either side has. DuckDB and PyIceberg both accept it."""
    connection.register("incoming", _stream(table.scan(selected_fields=("score_date",))))
    rows = connection.execute(
        f"""
        select distinct cast(date_trunc('month', score_date) as date) from (
            select score_date from lake.{quoted} union all select score_date from incoming
        ) order by 1
        """
    ).fetchall()
    connection.unregister("incoming")
    return [_within(first) for (first,) in rows]


def _within(first: date) -> str:
    after = (first + timedelta(days=31)).replace(day=1)
    return f"score_date >= '{first}' and score_date < '{after}'"


def _compare_columns(
    connection: duckdb.DuckDBPyConnection, result: TableResult, quoted: str, table: Table
) -> list[str]:
    """Report columns that differ. Returns the others, whose rows can be compared."""
    connection.register("incoming", schema_to_pyarrow(table.schema()).empty_table())
    local, remote = (_columns(connection, name) for name in (f"lake.{quoted}", "incoming"))
    connection.unregister("incoming")
    problems = [
        f"columns only {side}: {', '.join(extra)}"
        for side, extra in (
            ("local", [column for column in local if column not in remote]),
            ("AWS", [column for column in remote if column not in local]),
        )
        if extra
    ]
    shared = [column for column in local if column in remote]
    comparable = [column for column in shared if _comparable(local[column], remote[column])]
    problems += [
        f"column {column}: {local[column]} local, {remote[column]} AWS"
        for column in shared
        if column not in comparable
    ]
    result.problem = "; ".join(problems)
    return comparable


def _comparable(local: str, aws: str) -> bool:
    """Lists compare by the type of their elements."""
    while local.endswith("[]") and aws.endswith("[]"):
        local, aws = local.removesuffix("[]"), aws.removesuffix("[]")
    return local == aws or any({local, aws} <= group for group in _LOSSLESS)


def _compare_rows(
    connection: duckdb.DuckDBPyConnection,
    result: TableResult,
    quoted: str,
    table: Table,
    names: list[str],
    within: str = "true",
) -> None:
    """Add the differences in these columns, among the rows `within` a filter, to the result."""
    connection.register("incoming", _stream(table.scan(row_filter=within)))
    connection.execute(f"create or replace table aws.{quoted} as from incoming")
    connection.unregister("incoming")
    result.local_rows += _count(connection, f"lake.{quoted} where {within}")
    result.aws_rows += _count(connection, f"aws.{quoted}")
    if not names:  # already reported as a problem
        return

    # By name, so that the order of columns does not matter.
    columns = ", ".join(f'"{name}"' for name in names)
    local_rows = f"select {columns} from lake.{quoted} where {within}"
    aws_rows = f"select {columns} from aws.{quoted}"
    for name, rows, others in (
        ("only_local", local_rows, aws_rows),
        ("only_aws", aws_rows, local_rows),
    ):
        connection.execute(f"create or replace table {name} as {rows} except all {others}")

    result.only_local += _count(connection, "only_local")
    result.only_aws += _count(connection, "only_aws")
    # Sorted by value, so that two versions of one row are next to each other.
    examples = connection.execute(
        f"""
        select side || ': ' || shown from (
            select 'only local' as side, cast(t as varchar) as shown, * from only_local as t
            union all
            select 'only AWS', cast(t as varchar), * from only_aws as t
        ) order by {columns}, side limit {_EXAMPLES - len(result.examples)}
        """
    ).fetchall()
    result.examples += [example for (example,) in examples]


def _stream(scan: DataScan) -> pa.RecordBatchReader:
    """One data file at a time. PyIceberg's own reader loads every file of the scan at once."""
    schema = scan.projection()
    reader = ArrowScan(scan.table_metadata, scan.io, schema, scan.row_filter)
    batches = (batch for task in scan.plan_files() for batch in reader.to_record_batches([task]))
    target = schema_to_pyarrow(schema)
    return pa.RecordBatchReader.from_batches(target, batches).cast(target)


def _columns(connection: duckdb.DuckDBPyConnection, relation: str) -> dict[str, str]:
    """Each column's name and type."""
    rows = connection.execute(f"describe from {relation}").fetchall()
    return {name: kind for name, kind, *_ in rows}


def _count(connection: duckdb.DuckDBPyConnection, relation: str) -> int:
    ((count,),) = connection.execute(f"select count(*) from {relation}").fetchall()
    return int(count)


def summaries(
    connection: duckdb.DuckDBPyConnection, rules: dict[str, Any], last: date
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The backtest computed from each side, local first. Run `compare_tables` before it."""

    def summary(side: str, lake: str) -> dict[str, Any]:
        connection.execute(f"use {lake}")
        try:
            return backtest.summary(connection, rules, last)
        except (duckdb.CatalogException, duckdb.BinderException) as error:
            raise BacktestError(f"{side}: {str(error).splitlines()[0]}") from error

    return summary("local", "lake"), summary("AWS", "aws")


def render_table(result: TableResult) -> str:
    if result.not_compared:
        return f"{result.name}: {result.not_compared}"
    line = (
        f"{result.name}: {result.local_rows:,} local, {result.aws_rows:,} AWS, "
        f"{result.only_local:,} only local, {result.only_aws:,} only AWS"
    )
    lines = [line, *([result.problem] if result.problem else []), *result.examples]
    return "\n  ".join(lines)


def render_summary(side: str, summary: dict[str, Any]) -> str:
    """A catch rate never appears without its interval and workload."""
    lines = [f"backtest, {side}, rules {summary['rules']}"]
    if days := summary["days_without_epss"]:
        lines.append(f"  listings judged without EPSS scores: {', '.join(days)}")
    for period in summary["periods"]:
        lines.append(f"  {period['name']}")
        for result in period["results"]:
            low, high = result["interval"]
            judged = result["caught"] + result["missed"]
            lines.append(
                f"    {result['rule']}: caught {result['caught']} of {judged} "
                f"({result['rate'] or 0:.1%}, 95% interval {low:.1%} to {high:.1%}), "
                f"{result['flagged_per_day']:,} flagged per day"
            )
        if not period["results"]:
            lines.append("    No listings yet.")
    return "\n".join(lines)
