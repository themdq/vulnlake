"""Every change to a CVE record, from the CVE List's git history.

The daily zip files are not enough: records changed after the last hourly delta appear in
no delta file. Git has every change with the time it was published.
"""

import json
import re
from collections.abc import Iterator
from compression import zstd
from dataclasses import dataclass
from datetime import UTC, date, datetime
from io import BytesIO
from itertools import groupby
from pathlib import Path

from vulnlake.extract.git import REF, fetch, git, read_blobs
from vulnlake.manifest import ManifestEntry, current_entries
from vulnlake.raw_store import RawStore, new_run_id

SOURCE = "cve"
URL = "https://github.com/CVEProject/cvelistV5.git"
FIRST_DAY = date(2026, 6, 14)  # the day before EPSS v5, so the backtest window is covered
_RECORD = re.compile(r"cves/.+/CVE-\d{4}-\d+\.json")


@dataclass(frozen=True)
class _Change:
    commit: str
    committed_at: datetime
    path: str
    blob: str


def extract(
    *, url: str, raw_root: Path, cache: Path, first: date, fetched_at: datetime
) -> list[ManifestEntry]:
    """Save the full list as of the first commit, then one file of changes per day.

    Each file holds one JSON line per change. Its version is the last commit it covers,
    which is where the next run continues.
    """
    fetch(cache, url, since=first)
    saved = current_entries(raw_root, SOURCE).values()
    last = max(saved, key=lambda entry: entry.known_at).source_version if saved else None
    changes = _changes(cache, f"{last}..{REF}" if last else REF)

    baseline = changes[0].commit if changes and not last else None
    store = RawStore(raw_root)
    run_id = new_run_id()
    entries = []
    for _, group in groupby(changes, lambda c: (c.commit != baseline, c.committed_at.date())):
        batch = list(group)
        newest = batch[-1]
        entries.append(
            store.save(
                source=SOURCE,
                source_version=newest.commit,
                source_date=newest.committed_at.date(),
                run_id=run_id,
                filename=f"{newest.commit}.jsonl.zst",
                content=_bundle(cache, batch),
                known_at=newest.committed_at,
                fetched_at=fetched_at,
            )
        )
    return entries


def _changes(repo: Path, revisions: str) -> list[_Change]:
    """Changed CVE records, oldest first."""
    log = git(
        repo,
        *("log", "--reverse", "--first-parent", "--format=commit %H %cI"),
        *("--raw", "--no-abbrev", "--no-renames", revisions, "--", "cves"),
    ).decode()
    changes = []
    commit, committed_at = "", datetime.min.replace(tzinfo=UTC)
    for line in log.splitlines():
        if line.startswith("commit "):
            _, commit, stamp = line.split()
            committed_at = datetime.fromisoformat(stamp).astimezone(UTC)
        elif line.startswith(":"):
            details, path = line.split("\t")
            if not _RECORD.fullmatch(path):
                continue
            _, _, _, blob, status = details.split()
            if status == "D":
                # CVE records are rejected, never deleted. This has not happened since June
                # 2026, so stop rather than guess what it means.
                raise ValueError(f"commit {commit} deleted {path}")
            changes.append(_Change(commit, committed_at, path, blob))
    return changes


def _bundle(repo: Path, changes: list[_Change]) -> bytes:
    buffer = BytesIO()
    with zstd.ZstdFile(buffer, "w") as file:
        file.writelines(_lines(repo, changes))
    return buffer.getvalue()


def _lines(repo: Path, changes: list[_Change]) -> Iterator[bytes]:
    contents = read_blobs(repo, (change.blob for change in changes))
    for change, content in zip(changes, contents, strict=True):
        line = {
            "commit": change.commit,
            "committed_at": change.committed_at.isoformat(),
            "path": change.path,
            "blob": change.blob,
            "record": content.decode(),  # the exact text, not re-encoded JSON
        }
        yield json.dumps(line, ensure_ascii=False).encode() + b"\n"
