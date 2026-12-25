"""Fetching into the cached clone, after an earlier fetch was killed."""

import fcntl
import subprocess
from datetime import date
from pathlib import Path

import pytest

from tests.git_upstream import GitUpstream
from vulnlake.extract.git import GUARD, REF, SourceUnavailableError, fetch, git, read_blobs


@pytest.fixture
def upstream(tmp_path: Path) -> GitUpstream:
    upstream = GitUpstream(tmp_path / "upstream")
    upstream.commit({"a": "1"}, "2026-06-14T00:00:00Z")
    return upstream


def test_what_a_killed_fetch_left_does_not_block_the_next_one(
    upstream: GitUpstream, tmp_path: Path
) -> None:
    clone = tmp_path / "source.git"
    fetch(clone, upstream.url, since=date(2026, 6, 1))
    newest = upstream.commit({"a": "2"}, "2026-06-15T00:00:00Z")
    left = [
        clone / "shallow.lock",
        clone / "refs" / "heads" / "upstream.lock",
        clone / "objects" / "pack" / "tmp_pack_abc123",
    ]
    for file in left:
        file.touch()

    fetch(clone, upstream.url)

    assert git(clone, "rev-parse", REF).decode().strip() == newest
    assert not any(file.exists() for file in left)


def test_a_fetch_that_is_still_running_is_left_alone(upstream: GitUpstream, tmp_path: Path) -> None:
    clone = tmp_path / "source.git"
    fetch(clone, upstream.url)
    lock = clone / "shallow.lock"
    lock.touch()

    with (clone / GUARD).open("w") as running:
        fcntl.flock(running, fcntl.LOCK_EX)
        with pytest.raises(SourceUnavailableError, match="still running"):
            fetch(clone, upstream.url)

    assert lock.exists()


def test_a_killed_init_does_not_block_later_fetches(upstream: GitUpstream, tmp_path: Path) -> None:
    clone = tmp_path / "source.git"
    clone.mkdir()
    (clone / "config.lock").touch()

    fetch(clone, upstream.url)

    assert git(clone, "rev-parse", REF)


def test_a_failed_git_command_says_why(tmp_path: Path) -> None:
    with pytest.raises(subprocess.CalledProcessError, match="cannot change to"):
        git(tmp_path / "missing", "rev-parse", "HEAD")


def test_a_failed_read_of_many_files_says_why(tmp_path: Path) -> None:
    with pytest.raises(subprocess.CalledProcessError, match="cannot change to"):
        list(read_blobs(tmp_path / "missing", ["0" * 40]))
