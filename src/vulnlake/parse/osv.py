"""One OSV snapshot to one row per package, advisory and CVE."""

import json
import logging
from compression import zstd
from typing import Any

import pyarrow as pa
from packaging.utils import canonicalize_name

from vulnlake.lake.tables import OSV_MATCH
from vulnlake.manifest import ManifestEntry

logger = logging.getLogger(__name__)

_REQUIRED = {"id", "modified", "affected"}
_KNOWN = _REQUIRED | {
    "aliases",
    "credits",
    "database_specific",
    "details",
    "published",
    "references",
    "related",
    "schema_version",
    "severity",
    "summary",
    "upstream",
    "withdrawn",
}


def parse(content: bytes, entry: ManifestEntry) -> pa.Table:
    snapshot = json.loads(zstd.decompress(content))
    advisories: dict[str, dict[str, Any]] = snapshot["advisories"]
    unknown: set[str] = set()
    for osv_id, advisory in advisories.items():
        missing = sorted(field for field in _REQUIRED if not advisory.get(field))
        if missing:
            raise ValueError(f"osv {osv_id} is missing {', '.join(missing)}")
        unknown |= advisory.keys() - _KNOWN
    if unknown:
        logger.warning("osv %s: unknown fields: %s", entry.source_version, sorted(unknown))

    rows = [
        {
            "source_version": entry.source_version,
            "known_at": entry.known_at,
            "purl": purl,
            "osv_id": osv_id,
            "cve_id": cve_id,
            "summary": advisories[osv_id].get("summary"),
            "fixed_in": _fixed_in(advisories[osv_id], purl),
            "run_id": entry.run_id,
        }
        for purl, osv_ids in snapshot["matches"].items()
        for osv_id in osv_ids
        if not advisories[osv_id].get("withdrawn")
        for cve_id in _cve_ids(advisories[osv_id])
    ]
    return pa.Table.from_pylist(rows, schema=OSV_MATCH.schema)


def _cve_ids(advisory: dict[str, Any]) -> list[str | None]:
    """Its CVEs, or a single None so that an advisory without one is still kept."""
    names = {advisory["id"], *advisory.get("aliases", [])}
    return [*sorted(name for name in names if name.startswith("CVE-"))] or [None]


def _fixed_in(advisory: dict[str, Any], purl: str) -> list[str]:
    package = purl.removeprefix("pkg:pypi/").split("@")[0]
    versions = {
        event["fixed"]
        for affected in advisory["affected"]
        if canonicalize_name(affected.get("package", {}).get("name", "")) == package
        for span in affected.get("ranges", [])
        if span["type"] == "ECOSYSTEM"
        for event in span["events"]
        if "fixed" in event
    }
    return sorted(versions)
