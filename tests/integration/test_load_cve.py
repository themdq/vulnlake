"""Raw CVE files into a real Iceberg table on disk, when files repeat each other's commits."""

import json
from collections.abc import Iterator
from compression import zstd
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pyiceberg.catalog import Catalog

from tests.lake import cve_record
from vulnlake.lake.catalog import local_catalog
from vulnlake.lake.load import CVE, LoadResult, load
from vulnlake.raw_store import RawStore

START = datetime(2026, 11, 30, 23, tzinfo=UTC)


@pytest.fixture
def catalog(tmp_path: Path) -> Iterator[Catalog]:
    with local_catalog(tmp_path) as catalog:
        yield catalog


def save(tmp_path: Path, commits: list[int], run_id: str, blob: str = "b") -> None:
    """A file with these commits. Commit n is made n hours after the start, and changes CVE-1-n."""
    lines = [
        json.dumps(
            {
                "commit": f"c{n}",
                "committed_at": (START + timedelta(hours=n)).isoformat(),
                "path": "p",
                "blob": f"{blob}{n}",
                "record": json.dumps(cve_record(f"CVE-1-{n}", 5.0)),
            }
        )
        for n in commits
    ]
    newest = START + timedelta(hours=commits[-1])
    RawStore(tmp_path / "raw").save(
        source="cve",
        source_version=f"c{commits[-1]}",
        source_date=newest.date(),
        run_id=run_id,
        filename=f"c{commits[-1]}.jsonl.zst",
        content=zstd.compress("\n".join(lines).encode()),
        known_at=newest,
        fetched_at=newest,
    )


def rows(catalog: Catalog) -> list[tuple[str, str, str]]:
    """Each change, with the run it was first loaded from."""
    table = catalog.load_table("bronze.cve_change").scan().to_arrow().to_pylist()
    return sorted((row["commit_sha"], row["cve_id"], row["run_id"]) for row in table)


def test_a_change_in_two_files_of_one_load_is_kept_once(tmp_path: Path, catalog: Catalog) -> None:
    save(tmp_path, [1, 2], "run-1")
    save(tmp_path, [2, 3], "run-2")

    assert load(catalog, tmp_path / "raw", CVE).files == 2

    assert rows(catalog) == [
        ("c1", "CVE-1-1", "run-1"),
        ("c2", "CVE-1-2", "run-1"),
        ("c3", "CVE-1-3", "run-2"),
    ]


@pytest.mark.parametrize("order", [([1, 2], [1, 2, 3]), ([1, 2, 3], [1, 2])])
def test_a_change_already_in_bronze_is_skipped(
    tmp_path: Path, catalog: Catalog, order: tuple[list[int], list[int]]
) -> None:
    for number, commits in enumerate(order):
        save(tmp_path, commits, f"run-{number}")
        load(catalog, tmp_path / "raw", CVE)

    assert [commit for commit, _, _ in rows(catalog)] == ["c1", "c2", "c3"]
    assert load(catalog, tmp_path / "raw", CVE) == LoadResult(files=0, rows=0)


def test_a_file_that_starts_in_an_earlier_month_is_matched_too(
    tmp_path: Path, catalog: Catalog
) -> None:
    save(tmp_path, [0], "run-1")  # November
    save(tmp_path, [0, 1], "run-2")  # December

    load(catalog, tmp_path / "raw", CVE)

    assert [commit for commit, _, _ in rows(catalog)] == ["c0", "c1"]


def test_a_shorter_file_with_the_same_last_commit_removes_nothing(
    tmp_path: Path, catalog: Catalog
) -> None:
    """Three loads, because each file arrives alone. c1 must outlive the file it came from."""
    save(tmp_path, [1, 2, 3], "run-1")
    load(catalog, tmp_path / "raw", CVE)
    save(tmp_path, [1], "run-2")
    load(catalog, tmp_path / "raw", CVE)
    save(tmp_path, [2, 3], "run-3")
    load(catalog, tmp_path / "raw", CVE)

    assert [commit for commit, _, _ in rows(catalog)] == ["c1", "c2", "c3"]


def test_reloading_after_a_crash_changes_nothing(tmp_path: Path, catalog: Catalog) -> None:
    save(tmp_path, [1, 2], "run-1")
    load(catalog, tmp_path / "raw", CVE)
    before = rows(catalog)
    catalog.drop_table("ops.manifest")  # as if the load had stopped before it recorded the file

    assert load(catalog, tmp_path / "raw", CVE) == LoadResult(files=1, rows=2)

    assert rows(catalog) == before


def test_different_content_for_one_change_is_not_hidden(tmp_path: Path, catalog: Catalog) -> None:
    """It cannot happen in git. If it did, the dbt key test must see both rows and fail."""
    save(tmp_path, [1], "run-1")
    save(tmp_path, [1, 2], "run-2", blob="other")

    load(catalog, tmp_path / "raw", CVE)

    assert [commit for commit, _, _ in rows(catalog)] == ["c1", "c1", "c2"]
