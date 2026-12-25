"""Where the Iceberg catalog lives: SQLite on this machine, or AWS Glue."""

from pathlib import Path
from typing import Any

from pyiceberg.catalog import Catalog, load_catalog


def local_catalog(data_dir: Path) -> Catalog:
    """A SQLite catalog. Use it in a `with` block. It does not support concurrent writers."""
    warehouse = (data_dir / "warehouse").resolve()
    warehouse.mkdir(parents=True, exist_ok=True)
    return load_catalog(
        "local",
        type="sql",
        uri=f"sqlite:///{warehouse / 'catalog.db'}",
        warehouse=warehouse.as_uri(),
    )


def glue_catalog(bucket: str, region: str) -> Catalog:
    """The Glue catalog of one region.

    Tables land in `warehouse/<database>/<table>` because Terraform sets that location on
    each Glue database. The warehouse given here is used only for a database without one.
    """
    properties: dict[str, Any] = {
        "client.region": region,
        # One attempt per Glue request. If an update is applied but its response is lost, Glue
        # refuses the repeated request as out of date. PyIceberg then takes the commit for
        # failed and deletes files that the table already points to.
        "glue.max-retries": 0,
    }
    return load_catalog("aws", type="glue", warehouse=f"s3://{bucket}/warehouse", **properties)
