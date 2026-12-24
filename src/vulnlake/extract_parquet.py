"""A small Parquet copy of what the dashboard needs, so it never touches the lake.

It is for local use. It holds a few EPSS scores, which we do not republish.
"""

from pathlib import Path

import duckdb

TABLES = (
    "gold.asset_deadline",
    "gold.backtest_event",
    "gold.backtest_workload",
    "gold.cve_signal",
    "silver.component_vuln",
    "silver.cve_history",
    "silver.kev_history",
)


def write(database: Path, folder: Path) -> None:
    """Replace each file whole, so a reader never sees half of one."""
    folder.mkdir(parents=True, exist_ok=True)
    with duckdb.connect(str(database), read_only=True) as connection:
        connection.execute("set TimeZone = 'UTC'")
        for table in TABLES:
            target = folder / f"{table}.parquet"
            partial = target.with_suffix(".partial")
            connection.execute(f"copy {table} to '{_quoted(partial)}' (format parquet)")
            partial.replace(target)


def connect(folder: Path) -> duckdb.DuckDBPyConnection:
    """The extract under the same table names as the lake."""
    connection = duckdb.connect()
    connection.execute("set TimeZone = 'UTC'")
    connection.execute("create schema silver; create schema gold")
    for table in TABLES:
        path = _quoted(folder / f"{table}.parquet")
        connection.execute(f"create view {table} as select * from read_parquet('{path}')")
    return connection


def _quoted(path: Path) -> str:
    return str(path).replace("'", "''")
