"""One version of the KEV catalog to rows."""

import json
import logging
from datetime import date
from typing import Any

import pyarrow as pa

from vulnlake.lake.tables import KEV_SNAPSHOT
from vulnlake.manifest import ManifestEntry

logger = logging.getLogger(__name__)

# Source field to column. Required fields follow CISA's published JSON schema.
_REQUIRED = {
    "cveID": "cve_id",
    "vendorProject": "vendor_project",
    "product": "product",
    "vulnerabilityName": "vulnerability_name",
    "dateAdded": "date_added",
    "dueDate": "due_date",
    "shortDescription": "short_description",
    "requiredAction": "required_action",
}
_OPTIONAL = {
    "knownRansomwareCampaignUse": "ransomware_use",
    "forensicTriage": "forensic_triage",
    "notes": "notes",
    "cwes": "cwes",
}
_KNOWN = _REQUIRED | _OPTIONAL


def parse(content: bytes, entry: ManifestEntry) -> pa.Table:
    label = f"kev {entry.source_version}"
    items = json.loads(content).get("vulnerabilities")
    if not isinstance(items, list):
        raise ValueError(f"{label}: no vulnerabilities list")

    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    unknown: set[str] = set()
    for item in items:
        cve_id = item.get("cveID")
        missing = [field for field in _REQUIRED if item.get(field) is None]
        if missing:
            raise ValueError(f"{label}: {cve_id} is missing {', '.join(missing)}")
        if cve_id in seen:
            raise ValueError(f"{label}: duplicate entry for {cve_id}")
        seen.add(cve_id)

        extra = {field: value for field, value in item.items() if field not in _KNOWN}
        unknown |= extra.keys()
        row = {column: item.get(field) for field, column in _KNOWN.items()}
        rows.append(
            row
            | {
                "commit_sha": entry.source_version,
                "known_at": entry.known_at,
                "date_added": date.fromisoformat(item["dateAdded"]),
                "due_date": date.fromisoformat(item["dueDate"]),
                "extra_json": json.dumps(extra, sort_keys=True) if extra else None,
                "run_id": entry.run_id,
            }
        )
    if unknown:
        logger.warning(
            "%s: unknown fields kept in extra_json: %s", label, ", ".join(sorted(unknown))
        )
    return pa.Table.from_pylist(rows, schema=KEV_SNAPSHOT.schema)
