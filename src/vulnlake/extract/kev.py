"""KEV history: every version of the catalog in CISA's git repository."""

import json
from datetime import UTC, datetime
from pathlib import Path

from vulnlake.extract.git import REF, fetch, git
from vulnlake.manifest import ManifestEntry, Status, read_entries
from vulnlake.raw_store import RawStore, new_run_id

SOURCE = "kev"
URL = "https://github.com/cisagov/kev-data.git"
FILENAME = "known_exploited_vulnerabilities.json"


def extract(*, url: str, raw_root: Path, cache: Path, fetched_at: datetime) -> list[ManifestEntry]:
    """Save each catalog version not seen before. Returns the new entries, oldest first.

    `cache` is a bare clone, kept so later runs download only new commits.
    """
    fetch(cache, url)

    seen = {entry.source_version for entry in read_entries(raw_root, SOURCE)}
    store = RawStore(raw_root)
    run_id = new_run_id()
    log = git(cache, "log", "--reverse", "--format=%H %cI", REF, "--", FILENAME).decode()
    saved = []
    for line in log.splitlines():
        sha, committed = line.split()
        if sha in seen:
            continue
        known_at = datetime.fromisoformat(committed).astimezone(UTC)
        content = git(cache, "show", f"{sha}:{FILENAME}")
        saved.append(
            store.save(
                source=SOURCE,
                source_version=sha,
                source_date=known_at.date(),
                run_id=run_id,
                filename=f"{sha}.json",
                content=content,
                known_at=known_at,
                fetched_at=fetched_at,
                status=_status(content),
            )
        )
    return saved


def _status(content: bytes) -> Status:
    try:
        json.loads(content)
    except ValueError:
        return "quarantined"
    return "ok"
