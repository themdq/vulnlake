"""Expose bronze to DuckDB under the same names Athena will use.

An Iceberg table's current metadata file changes with every write, so the views are
rebuilt after each load.
"""

from pathlib import Path

import duckdb
from pyiceberg.catalog import Catalog


def refresh_views(catalog: Catalog, database: Path) -> None:
    with duckdb.connect(str(database)) as connection:
        connection.execute("install iceberg; load iceberg")
        for namespace in catalog.list_namespaces():
            schema = ".".join(namespace)
            connection.execute(f'create schema if not exists "{schema}"')
            for *_, name in catalog.list_tables(namespace):
                metadata = catalog.load_table((*namespace, name)).metadata_location
                location = metadata.replace("'", "''")
                connection.execute(
                    f'create or replace view "{schema}"."{name}" as '
                    f"select * from iceberg_scan('{location}')"
                )
