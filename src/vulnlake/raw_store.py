"""Immutable storage for raw source files."""

import hashlib
import os
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date, datetime
from pathlib import Path
from typing import BinaryIO

from vulnlake.manifest import MANIFEST_SUFFIX, ManifestEntry, Status


def new_run_id() -> str:
    """A unique id that sorts by creation time."""
    return str(uuid.uuid7())


class RawStore:
    """Saves files under `<source>/<source_date>/<run_id>/` and never replaces one."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def save(
        self,
        *,
        source: str,
        source_version: str,
        source_date: date,
        run_id: str,
        filename: str,
        content: bytes,
        known_at: datetime,
        fetched_at: datetime,
        status: Status = "ok",
    ) -> ManifestEntry:
        for part in (source, run_id, filename):
            if part in ("", ".", "..") or "/" in part or "\\" in part:
                raise ValueError(f"not a valid path part: {part!r}")

        path = Path(source, source_date.isoformat(), run_id, filename)
        entry = ManifestEntry(
            run_id=run_id,
            source=source,
            source_version=source_version,
            source_date=source_date,
            known_at=known_at,
            fetched_at=fetched_at,
            sha256=hashlib.sha256(content).hexdigest(),
            path=path.as_posix(),
            status=status,
        )
        target = self.root / path
        _write_once(target, content)
        # Written last: a raw file without an entry is an interrupted run, and is ignored.
        _write_once(target.with_name(filename + MANIFEST_SUFFIX), entry.to_json().encode())
        return entry


@contextmanager
def whole_file(target: Path, *, replace: bool = False) -> Iterator[BinaryIO]:
    """Write the whole file or nothing: `target` appears when the block ends without an error.

    An existing target raises FileExistsError, unless `replace` is set.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(f".{target.name}.{uuid.uuid4().hex}.partial")
    try:
        with partial.open("xb") as file:
            yield file
            file.flush()
            os.fsync(file.fileno())
        if replace:
            partial.replace(target)
        else:
            target.hardlink_to(partial)  # unlike a rename, this fails if the target exists
    finally:
        partial.unlink(missing_ok=True)


def _write_once(target: Path, content: bytes) -> None:
    with whole_file(target) as file:
        file.write(content)
