"""KEV extraction against a small local git repository. No network."""

from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from tests.git_upstream import GitUpstream
from vulnlake import cli
from vulnlake.extract import kev
from vulnlake.extract.git import SourceUnavailableError
from vulnlake.manifest import current_entries, read_entries

FETCHED_AT = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)


class Upstream(GitUpstream):
    """Stands in for cisagov/kev-data."""

    def commit_catalog(self, content: str, when: str) -> str:
        return self.commit({kev.FILENAME: content}, when)


@pytest.fixture
def upstream(tmp_path: Path) -> Upstream:
    return Upstream(tmp_path / "upstream")


def run(upstream: Upstream, tmp_path: Path) -> list[str]:
    entries = kev.extract(
        url=str(upstream.path),
        raw_root=tmp_path / "raw",
        cache=tmp_path / "cache" / "kev.git",
        fetched_at=FETCHED_AT,
    )
    return [entry.source_version for entry in entries]


def test_every_commit_becomes_a_raw_file_known_at_its_commit_time(
    upstream: Upstream, tmp_path: Path
) -> None:
    first = upstream.commit_catalog('{"count": 1}', "2026-12-22T23:30:00-06:00")
    second = upstream.commit_catalog('{"count": 2}', "2026-12-23T19:50:11Z")

    assert run(upstream, tmp_path) == [first, second]
    entry = current_entries(tmp_path / "raw", "kev")[first]
    assert entry.known_at == datetime(2026, 12, 23, 5, 30, tzinfo=UTC)
    assert entry.source_date == date(2026, 12, 23)
    assert (tmp_path / "raw" / entry.path).read_text(encoding="utf-8") == '{"count": 1}'


def test_commits_that_do_not_touch_the_catalog_are_skipped(
    upstream: Upstream, tmp_path: Path
) -> None:
    upstream.commit({"README.md": "hello"}, "2026-12-22T00:00:00Z")
    catalog = upstream.commit_catalog("{}", "2026-12-23T00:00:00Z")

    assert run(upstream, tmp_path) == [catalog]


def test_second_run_fetches_only_new_commits(upstream: Upstream, tmp_path: Path) -> None:
    upstream.commit_catalog('{"count": 1}', "2026-12-22T00:00:00Z")
    run(upstream, tmp_path)
    new = upstream.commit_catalog('{"count": 2}', "2026-12-23T00:00:00Z")

    assert run(upstream, tmp_path) == [new]
    assert run(upstream, tmp_path) == []


def test_invalid_json_is_kept_but_quarantined(upstream: Upstream, tmp_path: Path) -> None:
    broken = upstream.commit_catalog(
        '{"vulnerabilities": [{"cveID": "CVE-20', "2025-02-26T05:44:29Z"
    )

    run(upstream, tmp_path)

    (entry,) = read_entries(tmp_path / "raw", "kev")
    assert (entry.source_version, entry.status) == (broken, "quarantined")
    assert (tmp_path / "raw" / entry.path).read_bytes().endswith(b"CVE-20")
    assert current_entries(tmp_path / "raw", "kev") == {}
    assert run(upstream, tmp_path) == [], "a quarantined commit is not fetched again"


def test_unreachable_source_fails_without_leaving_raw_files(tmp_path: Path) -> None:
    with pytest.raises(SourceUnavailableError):
        kev.extract(
            url=str(tmp_path / "missing"),
            raw_root=tmp_path / "raw",
            cache=tmp_path / "cache" / "kev.git",
            fetched_at=FETCHED_AT,
        )

    assert not (tmp_path / "raw").exists()


def test_cli_extracts_kev_and_reports_the_counts(
    upstream: Upstream,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    upstream.commit_catalog("{}", "2026-12-22T00:00:00Z")
    upstream.commit_catalog("{", "2026-12-23T00:00:00Z")
    monkeypatch.setattr(kev, "URL", str(upstream.path))

    cli.main(["--data-dir", str(tmp_path / "data"), "extract", "kev"])

    assert capsys.readouterr().out == "kev: 2 new files, 1 quarantined\n"
    assert len(read_entries(tmp_path / "data" / "raw", "kev")) == 2
