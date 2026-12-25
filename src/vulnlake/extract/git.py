"""Read an upstream git repository through a bare clone kept in the cache folder."""

import fcntl
import os
import subprocess
import tempfile
from collections.abc import Iterable, Iterator
from datetime import date
from pathlib import Path

REF = "refs/heads/upstream"
GUARD = "vulnlake-fetch"
"""Locked for as long as a fetch runs, even one whose parent was killed."""


class SourceUnavailableError(Exception):
    """The upstream repository could not be fetched."""


def fetch(cache: Path, url: str, *, since: date | None = None) -> None:
    """Get new commits. `since` limits how far back the first fetch goes."""
    cache.mkdir(parents=True, exist_ok=True)
    git(cache, "init", "--quiet", "--bare")
    first_time = not git(cache, "for-each-ref", REF)
    shallow = [f"--shallow-since={since}T00:00:00Z"] if since and first_time else []
    with (cache / GUARD).open("w") as guard:
        try:
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise SourceUnavailableError(f"another fetch into {cache} is still running") from error
        _remove_leftovers(cache)
        try:
            git(
                cache,
                *("fetch", "--quiet", "--no-tags", *shallow, url, f"+HEAD:{REF}"),
                keep_open=(guard.fileno(),),
            )
        except subprocess.CalledProcessError as error:
            raise SourceUnavailableError(error.stderr.decode(errors="replace").strip()) from error


def _remove_leftovers(cache: Path) -> None:
    """A killed fetch leaves git's locks, which block every later one, and half a download."""
    for pattern in ("*.lock", "objects/pack/tmp_*"):
        for file in list(cache.rglob(pattern)):
            file.unlink()


def git(repo: Path, *args: str, keep_open: tuple[int, ...] = ()) -> bytes:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        env=os.environ | {"GIT_TERMINAL_PROMPT": "0"},
        timeout=1800,
        pass_fds=keep_open,
    ).stdout


def read_blobs(repo: Path, blobs: Iterable[str]) -> Iterator[bytes]:
    """The contents of many files, in order, from one git process."""
    with tempfile.TemporaryFile() as wanted:
        wanted.writelines(f"{blob}\n".encode() for blob in blobs)
        wanted.seek(0)
        command = ["git", "-C", str(repo), "cat-file", "--batch"]
        with subprocess.Popen(command, stdin=wanted, stdout=subprocess.PIPE) as process:
            assert process.stdout is not None
            while header := process.stdout.readline():
                name, *rest = header.split()
                if len(rest) != 2:
                    raise ValueError(f"git cannot read {name.decode()}")
                yield process.stdout.read(int(rest[1]))
                process.stdout.read(1)  # the newline git adds after each file
