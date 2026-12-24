"""The manifest: one entry per fetched raw file.

Each entry is a small JSON file next to the raw file it describes. Entries are never
edited. Which run is current is worked out from them, so a rerun changes nothing on disk.
"""

import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Literal

type Status = Literal["ok", "quarantined"]

MANIFEST_SUFFIX = ".manifest.json"


@dataclass(frozen=True, kw_only=True)
class ManifestEntry:
    run_id: str
    source: str
    source_version: str
    source_date: date
    known_at: datetime
    """When the content was provably public."""
    fetched_at: datetime
    sha256: str
    path: str
    """Raw file path, relative to the raw root."""
    status: Status

    def __post_init__(self) -> None:
        for name in ("known_at", "fetched_at"):
            value: datetime = getattr(self, name)
            if value.tzinfo is None:
                raise ValueError(f"{name} needs a timezone")
            object.__setattr__(self, name, value.astimezone(UTC))

    def to_json(self) -> str:
        return json.dumps(asdict(self), default=lambda value: value.isoformat(), indent=2) + "\n"

    @classmethod
    def from_json(cls, text: str) -> ManifestEntry:
        fields = json.loads(text)
        fields["source_date"] = date.fromisoformat(fields["source_date"])
        for name in ("known_at", "fetched_at"):
            fields[name] = datetime.fromisoformat(fields[name])
        return cls(**fields)


def read_entries(root: Path, source: str) -> list[ManifestEntry]:
    """Every entry for a source, oldest fetch first."""
    paths = (root / source).rglob(f"*{MANIFEST_SUFFIX}")
    entries = [ManifestEntry.from_json(path.read_text(encoding="utf-8")) for path in paths]
    return sorted(entries, key=lambda entry: (entry.fetched_at, entry.run_id, entry.path))


def select_current(entries: Iterable[ManifestEntry]) -> dict[str, ManifestEntry]:
    """The last good fetch of each source version, given entries oldest first."""
    return {entry.source_version: entry for entry in entries if entry.status == "ok"}


def current_entries(root: Path, source: str) -> dict[str, ManifestEntry]:
    return select_current(read_entries(root, source))
