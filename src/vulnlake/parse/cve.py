"""CVE record changes to rows: state, one CVSS score and CISA's SSVC values."""

import json
from compression import zstd
from datetime import UTC, datetime
from io import BytesIO
from typing import Any

import pyarrow as pa

from vulnlake.lake.tables import CVE_CHANGE
from vulnlake.manifest import ManifestEntry

_BATCH = 50_000
_CVSS = {"cvssV4_0": "4.0", "cvssV3_1": "3.1", "cvssV3_0": "3.0", "cvssV2_0": "2.0"}
_SSVC = {
    "Exploitation": ("ssvc_exploitation", {"none", "poc", "active"}),
    "Automatable": ("ssvc_automatable", {"yes", "no"}),
    "Technical Impact": ("ssvc_technical_impact", {"partial", "total"}),
}
# SSVC version 1 called this decision Virulence. A few 2022 assessments kept its labels.
_OLD_LABELS = {"slow": "no", "rapid": "yes"}
_LONG_AGO = datetime.min.replace(tzinfo=UTC)


def parse(content: bytes, entry: ManifestEntry) -> pa.Table:
    batches: list[pa.RecordBatch] = []
    rows: list[dict[str, Any]] = []
    schema = CVE_CHANGE.schema
    with zstd.ZstdFile(BytesIO(content)) as file:
        for line in file:
            rows.append(_row(json.loads(line), entry))
            if len(rows) == _BATCH:  # the full list is large: do not hold it all as dicts
                batches.append(pa.RecordBatch.from_pylist(rows, schema=schema))
                rows = []
    batches.append(pa.RecordBatch.from_pylist(rows, schema=schema))
    return pa.Table.from_batches(batches, schema=schema)


def _row(line: dict[str, Any], entry: ManifestEntry) -> dict[str, Any]:
    try:
        record = json.loads(line["record"])
        metadata = record["cveMetadata"]
        containers = record["containers"]
        cisa = [
            metric
            for container in containers.get("adp", [])
            if container["providerMetadata"].get("shortName") == "CISA-ADP"
            for metric in container.get("metrics", [])
        ]
        cvss_version, cvss_score = (
            _cvss(containers["cna"].get("metrics", []))
            or _cvss(cisa)
            or (
                None,
                None,
            )
        )
        return {
            "cve_id": metadata["cveId"],
            "known_at": datetime.fromisoformat(line["committed_at"]),
            "commit_sha": line["commit"],
            "state": metadata["state"],
            "date_published": _utc(metadata.get("datePublished")),
            "cvss_version": cvss_version,
            "cvss_score": cvss_score,
            **_ssvc(cisa),
            "record_blob": line["blob"],
            "source_version": entry.source_version,
            "run_id": entry.run_id,
        }
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(f"cve {line['commit']} {line['path']}: {error!r}") from error


def _cvss(metrics: list[dict[str, Any]]) -> tuple[str, float] | None:
    """The newest CVSS version given, and the highest score in that version."""
    for field, version in _CVSS.items():
        scores = [float(metric[field]["baseScore"]) for metric in metrics if field in metric]
        if scores:
            return version, max(scores)
    return None


def _ssvc(metrics: list[dict[str, Any]]) -> dict[str, Any]:
    """CISA's newest SSVC values. All null when there is no assessment, which is not "none"."""
    row: dict[str, Any] = {column: None for column, _ in _SSVC.values()}
    row["ssvc_timestamp"] = None
    others = [metric["other"] for metric in metrics if "other" in metric]
    assessments = [other["content"] for other in others if other["type"] == "ssvc"]
    if not assessments:
        return row

    newest = max(assessments, key=lambda content: _utc(content.get("timestamp")) or _LONG_AGO)
    row["ssvc_timestamp"] = _utc(newest.get("timestamp"))
    for option in newest["options"]:
        for name, value in option.items():
            if name not in _SSVC:
                continue
            column, allowed = _SSVC[name]
            label = _OLD_LABELS.get(value.lower(), value.lower())
            if label not in allowed:
                raise ValueError(f"unexpected SSVC {name}: {value}")
            row[column] = label
    return row


def _utc(stamp: str | None) -> datetime | None:
    if stamp is None:
        return None
    parsed = datetime.fromisoformat(stamp)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)  # older records omit the zone
