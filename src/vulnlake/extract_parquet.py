"""A small Parquet copy of what the dashboard and API need, so they never touch the lake.

It is for local use. It holds a few EPSS scores, which we do not republish.
"""

import json
from datetime import date
from pathlib import Path
from typing import Any

import duckdb

from vulnlake import backtest

TABLES = (
    "gold.asset_deadline",
    "gold.backtest_event",
    "gold.backtest_workload",
    "gold.cve_signal",
    "silver.asset_component",
    "silver.component_vuln",
    "silver.cve_history",
    "silver.kev_history",
)


class MissingTableError(LookupError):
    """The extract was written by older code, or never."""


def write(database: Path, folder: Path, rules: dict[str, Any], last: date) -> None:
    """Replace each file whole, so a reader never sees half of one."""
    folder.mkdir(parents=True, exist_ok=True)
    with duckdb.connect(str(database), read_only=True) as connection:
        connection.execute("set TimeZone = 'UTC'")
        for table in TABLES:
            target = folder / f"{table}.parquet"
            partial = target.with_suffix(".partial")
            connection.execute(f"copy {table} to '{_quoted(partial)}' (format parquet)")
            partial.replace(target)
        summary = json.dumps(backtest.summary(connection, rules, last), indent=2)
    partial = folder / "backtest_summary.partial"
    partial.write_text(summary, encoding="utf-8")
    partial.replace(folder / "backtest_summary.json")


def connect(folder: Path) -> duckdb.DuckDBPyConnection:
    """The extract under the same table names as the lake."""
    if missing := [table for table in TABLES if not (folder / f"{table}.parquet").exists()]:
        raise MissingTableError(
            f"the extract in {folder} has no {', '.join(missing)}. Run `uv run vulnlake build`"
        )
    connection = duckdb.connect()
    connection.execute("set TimeZone = 'UTC'")
    connection.execute("create schema silver; create schema gold")
    for table in TABLES:
        path = _quoted(folder / f"{table}.parquet")
        connection.execute(f"create view {table} as select * from read_parquet('{path}')")
    return connection


def _quoted(path: Path) -> str:
    return str(path).replace("'", "''")
