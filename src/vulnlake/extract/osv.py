"""Which advisories OSV matches to our exact package versions, today."""

import json
from collections.abc import Callable, Sequence
from compression import zstd
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from vulnlake.extract.snapshot import save_if_changed
from vulnlake.manifest import ManifestEntry

SOURCE = "osv"
QUERY_URL = "https://api.osv.dev/v1/querybatch"
ADVISORY_URL = "https://api.osv.dev/v1/vulns/{osv_id}"
_BATCH = 1000  # OSV's limit
_DOWNLOADS = 8


def extract(
    purls: Sequence[str],
    raw_root: Path,
    fetched_at: datetime,
    *,
    get: Callable[[str], bytes | None],
    post: Callable[[str, bytes], bytes],
) -> list[ManifestEntry]:
    """Save one snapshot of every match. An incomplete answer raises and saves nothing."""
    matches: dict[str, list[str]] = {}
    for start in range(0, len(purls), _BATCH):
        batch = purls[start : start + _BATCH]
        query = {"queries": [{"package": {"purl": purl}} for purl in batch]}
        results = json.loads(post(QUERY_URL, json.dumps(query).encode()))["results"]
        if len(results) != len(batch):
            raise ValueError(f"osv: {len(results)} results for {len(batch)} packages")
        for purl, result in zip(batch, results, strict=True):
            if "next_page_token" in result:
                raise ValueError(f"osv: more than one page of matches for {purl}")
            matches[purl] = sorted(found["id"] for found in result.get("vulns", []))

    osv_ids = sorted({osv_id for found in matches.values() for osv_id in found})
    with ThreadPoolExecutor(_DOWNLOADS) as pool:
        bodies = list(pool.map(lambda osv_id: get(ADVISORY_URL.format(osv_id=osv_id)), osv_ids))
    advisories = {}
    for osv_id, body in zip(osv_ids, bodies, strict=True):
        if body is None:
            raise ValueError(f"osv: {osv_id} matched, but its advisory is missing")
        advisories[osv_id] = json.loads(body)

    snapshot = json.dumps({"matches": matches, "advisories": advisories}, sort_keys=True)
    content = zstd.compress(snapshot.encode())
    return save_if_changed(raw_root, SOURCE, "osv.json.zst", content, fetched_at)
