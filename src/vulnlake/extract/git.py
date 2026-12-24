"""Read an upstream git repository through a bare clone kept in the cache folder."""

import os
import subprocess
import tempfile
from collections.abc import Iterable, Iterator
from datetime import date
from pathlib import Path

REF = "refs/heads/upstream"


class SourceUnavailableError(Exception):
    """The upstream repository could not be fetched."""


def fetch(cache: Path, url: str, *, since: date | None = None) -> None:
    """Get new commits. `since` limits how far back the first fetch goes."""
    cache.mkdir(parents=True, exist_ok=True)
    git(cache, "init", "--quiet", "--bare")
    first_time = not git(cache, "for-each-ref", REF)
    shallow = [f"--shallow-since={since}T00:00:00Z"] if since and first_time else []
    try:
        git(cache, "fetch", "--quiet", "--no-tags", *shallow, url, f"+HEAD:{REF}")
    except subprocess.CalledProcessError as error:
        raise SourceUnavailableError(error.stderr.decode(errors="replace").strip()) from error


def git(repo: Path, *args: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        env=os.environ | {"GIT_TERMINAL_PROMPT": "0"},
        timeout=1800,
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
