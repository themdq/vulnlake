"""Where the Iceberg catalog lives. AWS Glue joins here in Milestone 4."""

from pathlib import Path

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
