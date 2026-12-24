"""Save what a source says now, but only if that differs from the last time."""

import hashlib
from datetime import datetime
from pathlib import Path

from vulnlake.manifest import ManifestEntry, current_entries
from vulnlake.raw_store import RawStore, new_run_id


def save_if_changed(
    raw_root: Path, source: str, filename: str, content: bytes, fetched_at: datetime
) -> list[ManifestEntry]:
    """For sources without a public history. Known from when we saw it, not from earlier."""
    previous = list(current_entries(raw_root, source).values())
    if previous:
        newest = max(previous, key=lambda entry: entry.known_at)
        if newest.sha256 == hashlib.sha256(content).hexdigest():
            return []
    return [
        RawStore(raw_root).save(
            source=source,
            source_version=fetched_at.isoformat(),
            source_date=fetched_at.date(),
            run_id=new_run_id(),
            filename=filename,
            content=content,
            known_at=fetched_at,
            fetched_at=fetched_at,
        )
    ]
