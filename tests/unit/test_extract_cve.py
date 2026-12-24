"""CVE List extraction against a small local git repository. No network."""

import json
from compression import zstd
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from tests.git_upstream import GitUpstream
from vulnlake.extract import cve
from vulnlake.extract.git import SourceUnavailableError
from vulnlake.manifest import ManifestEntry

A = "cves/2026/0xxx/CVE-2026-0001.json"
B = "cves/2026/0xxx/CVE-2026-0002.json"


@pytest.fixture
def upstream(tmp_path: Path) -> GitUpstream:
    upstream = GitUpstream(tmp_path / "upstream")
    upstream.commit({A: '{"v": "too old"}'}, "2026-05-01T00:00:00Z")
    upstream.commit({A: '{"v": 1}', "README.md": "x"}, "2026-06-14T00:10:00Z")
    return upstream


def run(upstream: GitUpstream, tmp_path: Path) -> list[ManifestEntry]:
    return cve.extract(
        url=upstream.url,
        raw_root=tmp_path / "raw",
        cache=tmp_path / "cache.git",
        first=date(2026, 6, 14),
        fetched_at=datetime(2026, 6, 20, tzinfo=UTC),
    )


def lines(tmp_path: Path, entry: ManifestEntry) -> list[tuple[str, str, str]]:
    text = zstd.decompress((tmp_path / "raw" / entry.path).read_bytes()).decode()
    records = [json.loads(line) for line in text.splitlines()]
    return [(r["committed_at"], r["path"], r["record"]) for r in records]


def test_first_file_is_the_full_list_and_later_days_hold_only_changes(
    upstream: GitUpstream, tmp_path: Path
) -> None:
    upstream.commit({B: '{"v": 1}'}, "2026-06-15T10:00:00Z")
    last = upstream.commit({A: '{"v": 2}'}, "2026-06-15T23:59:00Z")

    baseline, changes = run(upstream, tmp_path)

    assert lines(tmp_path, baseline) == [("2026-06-14T00:10:00+00:00", A, '{"v": 1}')]
    assert lines(tmp_path, changes) == [
        ("2026-06-15T10:00:00+00:00", B, '{"v": 1}'),
        ("2026-06-15T23:59:00+00:00", A, '{"v": 2}'),
    ]
    assert changes.source_version == last
    assert changes.known_at == datetime(2026, 6, 15, 23, 59, tzinfo=UTC)


def test_next_run_continues_from_the_last_saved_commit(
    upstream: GitUpstream, tmp_path: Path
) -> None:
    run(upstream, tmp_path)
    assert run(upstream, tmp_path) == []

    upstream.commit({B: '{"v": 1}'}, "2026-06-14T12:00:00Z")
    (entry,) = run(upstream, tmp_path)

    assert lines(tmp_path, entry) == [("2026-06-14T12:00:00+00:00", B, '{"v": 1}')]


def test_commits_without_cve_changes_are_not_replayed_every_run(
    upstream: GitUpstream, tmp_path: Path
) -> None:
    run(upstream, tmp_path)
    upstream.commit({"README.md": "y"}, "2026-06-16T00:00:00Z")

    assert run(upstream, tmp_path) == []


def test_only_cve_records_are_saved(upstream: GitUpstream, tmp_path: Path) -> None:
    upstream.commit({"cves/deltaLog.json": "[]", B: "{}"}, "2026-06-15T10:00:00Z")

    assert [path for _, path, _ in lines(tmp_path, run(upstream, tmp_path)[-1])] == [B]


def test_deleted_record_stops_the_run(upstream: GitUpstream, tmp_path: Path) -> None:
    upstream.commit({A: None}, "2026-06-15T10:00:00Z")

    with pytest.raises(ValueError, match=r"deleted.*CVE-2026-0001"):
        run(upstream, tmp_path)


def test_unreachable_source_fails_without_leaving_raw_files(tmp_path: Path) -> None:
    with pytest.raises(SourceUnavailableError):
        cve.extract(
            url=str(tmp_path / "missing"),
            raw_root=tmp_path / "raw",
            cache=tmp_path / "cache.git",
            first=date(2026, 6, 14),
            fetched_at=datetime(2026, 6, 20, tzinfo=UTC),
        )
    assert not (tmp_path / "raw").exists()
