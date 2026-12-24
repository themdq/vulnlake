"""Assets and their lockfiles to one row per package."""

import json
import re

import pyarrow as pa
from packaging.utils import canonicalize_name

from vulnlake.lake.tables import ASSET_COMPONENT
from vulnlake.manifest import ManifestEntry

_PINNED = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;*]+)\s*(?:;.*)?")


def components(lockfile: str) -> list[tuple[str, str]]:
    """Name and version of every package. Anything not pinned to one version is an error."""
    found = []
    for line in lockfile.splitlines():
        text = re.split(r"(?:^|\s)#", line)[0].strip()
        if not text:
            continue
        match = _PINNED.fullmatch(text)
        if not match:
            raise ValueError(f"not pinned to one version: {text!r}")
        found.append((str(canonicalize_name(match[1])), match[2]))
    return found


def purl(name: str, version: str) -> str:
    return f"pkg:pypi/{name}@{version}"


def parse(content: bytes, entry: ManifestEntry) -> pa.Table:
    rows = [
        {
            "source_version": entry.source_version,
            "known_at": entry.known_at,
            "asset_id": asset["id"],
            "is_exposed": asset["is_exposed"],
            "purl": purl(name, version),
            "package": name,
            "version": version,
            "run_id": entry.run_id,
        }
        for asset in json.loads(content)["assets"]
        for name, version in components(asset["lockfile"])
    ]
    return pa.Table.from_pylist(rows, schema=ASSET_COMPONENT.schema)
