"""Raw KEV files into a real Iceberg table on disk."""

import json
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from pyiceberg.catalog import Catalog

from vulnlake.lake.catalog import local_catalog
from vulnlake.lake.load import KEV, LoadResult, load
from vulnlake.manifest import Status
from vulnlake.raw_store import RawStore

DAY_1 = datetime(2026, 12, 22, 18, tzinfo=UTC)


@pytest.fixture
def catalog(tmp_path: Path) -> Iterator[Catalog]:
    with local_catalog(tmp_path) as catalog:
        yield catalog


def save(
    tmp_path: Path,
    sha: str,
    cves: list[str],
    run_id: str = "run-1",
    fetched_at: datetime = DAY_1,
    status: Status = "ok",
) -> None:
    items = [
        {
            "cveID": cve,
            "vendorProject": "v",
            "product": "p",
            "vulnerabilityName": "n",
            "dateAdded": "2026-12-22",
            "shortDescription": "d",
            "requiredAction": "a",
            "dueDate": "2026-12-25",
        }
        for cve in cves
    ]
    RawStore(tmp_path / "raw").save(
        source="kev",
        source_version=sha,
        source_date=date(2026, 12, 22),
        run_id=run_id,
        filename=f"{sha}.json",
        content=json.dumps({"vulnerabilities": items}).encode(),
        known_at=DAY_1,
        fetched_at=fetched_at,
        status=status,
    )


def rows(catalog: Catalog) -> list[tuple[str, str, str]]:
    table = catalog.load_table("bronze.kev_snapshot").scan().to_arrow().to_pylist()
    return sorted((row["commit_sha"], row["cve_id"], row["run_id"]) for row in table)


def test_each_commit_loads_as_its_own_snapshot(tmp_path: Path, catalog: Catalog) -> None:
    save(tmp_path, "a", ["CVE-1-1"])
    save(tmp_path, "b", ["CVE-1-1", "CVE-1-2"])

    assert load(catalog, tmp_path / "raw", KEV) == LoadResult(files=2, rows=3)
    assert rows(catalog) == [
        ("a", "CVE-1-1", "run-1"),
        ("b", "CVE-1-1", "run-1"),
        ("b", "CVE-1-2", "run-1"),
    ]


def test_loading_again_changes_nothing(tmp_path: Path, catalog: Catalog) -> None:
    save(tmp_path, "a", ["CVE-1-1"])
    load(catalog, tmp_path / "raw", KEV)

    assert load(catalog, tmp_path / "raw", KEV) == LoadResult(files=0, rows=0)
    assert len(rows(catalog)) == 1


def test_refetched_commit_replaces_only_its_own_rows(tmp_path: Path, catalog: Catalog) -> None:
    save(tmp_path, "a", ["CVE-1-1"])
    save(tmp_path, "b", ["CVE-1-1"])
    load(catalog, tmp_path / "raw", KEV)
    save(tmp_path, "a", ["CVE-1-9"], run_id="run-2", fetched_at=DAY_1 + timedelta(days=1))

    load(catalog, tmp_path / "raw", KEV)

    assert rows(catalog) == [("a", "CVE-1-9", "run-2"), ("b", "CVE-1-1", "run-1")]


def test_load_interrupted_before_the_manifest_does_not_duplicate_rows(
    tmp_path: Path, catalog: Catalog
) -> None:
    save(tmp_path, "a", ["CVE-1-1"])
    load(catalog, tmp_path / "raw", KEV)
    catalog.drop_table("ops.manifest")

    load(catalog, tmp_path / "raw", KEV)

    assert len(rows(catalog)) == 1


def test_manifest_table_records_every_file_including_quarantined(
    tmp_path: Path, catalog: Catalog
) -> None:
    save(tmp_path, "a", ["CVE-1-1", "CVE-1-2"])
    save(tmp_path, "b", [], status="quarantined")

    load(catalog, tmp_path / "raw", KEV)

    manifest = catalog.load_table("ops.manifest").scan().to_arrow().to_pylist()
    recorded = {(row["source_version"], row["status"], row["row_count"]) for row in manifest}
    assert recorded == {("a", "ok", 2), ("b", "quarantined", None)}
    assert {row["source_version"] for row in manifest if row["row_count"]} == {"a"}


def test_raw_file_changed_after_saving_is_refused(tmp_path: Path, catalog: Catalog) -> None:
    save(tmp_path, "a", ["CVE-1-1"])
    next((tmp_path / "raw").rglob("a.json")).write_bytes(b'{"vulnerabilities": []}')

    with pytest.raises(ValueError, match="hash"):
        load(catalog, tmp_path / "raw", KEV)
