"""Load raw files into bronze. Safe to rerun, and to resume after a crash.

One writer at a time. If two overlap, the second one fails (see `TableDefinition`), and its
next run loads what is still missing.
"""

import hashlib
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass
from itertools import groupby
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.compute as pc
from pyiceberg.catalog import Catalog
from pyiceberg.expressions import In
from pyiceberg.table import Table

from vulnlake.lake.tables import (
    ASSET_COMPONENT,
    CVE_CHANGE,
    EPSS_DAILY,
    KEV_SNAPSHOT,
    MANIFEST,
    OSV_MATCH,
    TableDefinition,
)
from vulnlake.manifest import ManifestEntry, read_entries, select_current
from vulnlake.parse import cve, epss, inventory, kev, osv

type Fetch = Callable[[ManifestEntry], None]
"""Brings an entry's raw file to the raw root, if it is not there."""


class MissingRawFileError(Exception):
    """A manifest sidecar is here, but its raw file is not."""


@dataclass(frozen=True)
class LoadResult:
    files: int
    rows: int


@dataclass(frozen=True)
class _Source:
    name: str
    table: TableDefinition
    parse: Callable[[bytes, ManifestEntry], pa.Table]
    key_column: str
    """The bronze column that identifies which source file a row came from."""
    key: Callable[[ManifestEntry], Any]
    batch: Callable[[ManifestEntry], str]
    """Files in the same batch are written in one commit."""
    identity: tuple[str, ...] = ()
    """Set if files may repeat each other's rows. A row that is in bronze is then never replaced."""


_KEV = _Source(
    name="kev",
    table=KEV_SNAPSHOT,
    parse=kev.parse,
    key_column="commit_sha",
    key=lambda entry: entry.source_version,
    batch=lambda entry: f"{entry.source_date:%Y}",
)


_EPSS = _Source(
    name="epss",
    table=EPSS_DAILY,
    parse=epss.parse,
    key_column="score_date",
    key=lambda entry: entry.source_date,
    # Five days are 2 million rows. A whole month would need about 5 GB of memory.
    batch=lambda entry: f"{entry.source_date:%Y-%m} {(entry.source_date.day - 1) // 5}",
)


_CVE = _Source(
    name="cve",
    table=CVE_CHANGE,
    parse=cve.parse,
    key_column="source_version",
    key=lambda entry: entry.source_version,
    batch=lambda entry: f"{entry.source_date:%Y-%m}",
    # Two machines may save files with some of the same commits. A commit and a CVE always
    # give the same blob. It is included so that anything else stays visible to the dbt tests.
    identity=("commit_sha", "cve_id", "record_blob"),
)


_INVENTORY = _Source(
    name="inventory",
    table=ASSET_COMPONENT,
    parse=inventory.parse,
    key_column="source_version",
    key=lambda entry: entry.source_version,
    batch=lambda entry: f"{entry.source_date:%Y-%m}",
)


_OSV = _Source(
    name="osv",
    table=OSV_MATCH,
    parse=osv.parse,
    key_column="source_version",
    key=lambda entry: entry.source_version,
    batch=lambda entry: f"{entry.source_date:%Y-%m}",
)


def load_kev(catalog: Catalog, raw_root: Path, *, fetch: Fetch | None = None) -> LoadResult:
    return _load(catalog, raw_root, _KEV, fetch)


def load_epss(catalog: Catalog, raw_root: Path, *, fetch: Fetch | None = None) -> LoadResult:
    return _load(catalog, raw_root, _EPSS, fetch)


def load_cve(catalog: Catalog, raw_root: Path, *, fetch: Fetch | None = None) -> LoadResult:
    return _load(catalog, raw_root, _CVE, fetch)


def load_inventory(catalog: Catalog, raw_root: Path, *, fetch: Fetch | None = None) -> LoadResult:
    return _load(catalog, raw_root, _INVENTORY, fetch)


def load_osv(catalog: Catalog, raw_root: Path, *, fetch: Fetch | None = None) -> LoadResult:
    return _load(catalog, raw_root, _OSV, fetch)


def _load(catalog: Catalog, raw_root: Path, source: _Source, fetch: Fetch | None) -> LoadResult:
    manifest = MANIFEST.ensure(catalog)
    bronze = source.table.ensure(catalog)
    entries = read_entries(raw_root, source.name)
    current = set(select_current(entries).values())
    recorded = _recorded_paths(manifest, source.name)
    pending = [entry for entry in entries if entry.path not in recorded]

    files = rows = 0
    pending.sort(key=lambda entry: (source.batch(entry), entry.source_date, entry.path))
    for _, group in groupby(pending, key=source.batch):
        batch = list(group)
        to_load = [entry for entry in batch if entry in current]
        if fetch:
            for entry in to_load:
                fetch(entry)
        tables = [source.parse(_read_raw(raw_root, entry), entry) for entry in to_load]
        if tables and source.identity:
            _append_unseen(bronze, source.identity, tables)
        elif tables:
            keys = [source.key(entry) for entry in to_load]
            _replace(bronze, source.key_column, keys, pa.concat_tables(tables))
        # Recorded last: if this is lost, the next run replaces or skips the same rows.
        counts = {entry.path: len(table) for entry, table in zip(to_load, tables, strict=True)}
        _record(manifest, batch, counts)
        files += len(tables)
        rows += sum(counts.values())
    return LoadResult(files=files, rows=rows)


def _replace(table: Table, column: str, keys: list[Any], data: pa.Table) -> None:
    """Swap in new rows for these keys, in one commit."""
    stale_rows = In(column, keys)  # type: ignore[call-arg, arg-type]  # stubs miss this form
    stale = table.scan(row_filter=stale_rows, selected_fields=(column,), limit=1).to_arrow()
    with table.transaction() as transaction:
        if len(stale):
            transaction.delete(stale_rows)
        if len(data):  # DuckDB cannot read the file that an empty append leaves
            transaction.append(data)


def _append_unseen(table: Table, identity: tuple[str, ...], files: list[pa.Table]) -> None:
    """Add the rows that are not in bronze or in an earlier file, in one commit.

    Nothing is deleted, not even rows from an earlier load of the same file: another file may
    have been skipped because of them.
    """
    times = pa.chunked_array([chunk for file in files for chunk in file["known_at"].chunks])
    span = pc.min_max(times).as_py()
    if span["min"] is None:
        return
    # The same change always has the same known_at, so older and newer rows are not read.
    seen = table.scan(
        row_filter=(
            f"known_at >= '{span['min'].isoformat()}' and known_at <= '{span['max'].isoformat()}'"
        ),
        selected_fields=identity,
    ).to_arrow()
    seen = seen.select(identity).cast(files[0].select(identity).schema)
    unseen = []
    for file in files:
        keys = file.select(identity)
        numbered = keys.append_column("row", pa.array(range(len(keys)), pa.int64()))
        new = numbered.join(seen, keys=list(identity), join_type="left anti")["row"]
        unseen.append(file.take(new.sort()))
        seen = pa.concat_tables([seen, keys])
    data = pa.concat_tables(unseen)
    if len(data):
        table.append(data)


def _read_raw(raw_root: Path, entry: ManifestEntry) -> bytes:
    try:
        content = (raw_root / entry.path).read_bytes()
    except FileNotFoundError as error:
        raise MissingRawFileError(
            f"{entry.path} is not in {raw_root}, only its manifest is. "
            "Get the missing raw files with: uv run vulnlake --lake aws pull"
        ) from error
    if hashlib.sha256(content).hexdigest() != entry.sha256:
        raise ValueError(f"{entry.path} does not match its recorded hash")
    return content


def _recorded_paths(manifest: Table, source: str) -> set[str]:
    scan = manifest.scan(row_filter=f"source = '{source}'", selected_fields=("path",))
    return set(scan.to_arrow()["path"].to_pylist())


def _record(manifest: Table, entries: Iterable[ManifestEntry], counts: dict[str, int]) -> None:
    rows = [asdict(entry) | {"row_count": counts.get(entry.path)} for entry in entries]
    manifest.append(pa.Table.from_pylist(rows, schema=MANIFEST.schema))
