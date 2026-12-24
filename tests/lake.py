"""Small raw files for tests."""

import gzip
import json
from compression import zstd
from datetime import datetime
from pathlib import Path
from typing import Any

import duckdb

from vulnlake.raw_store import RawStore


def item(cve: str, **changes: Any) -> dict[str, Any]:
    return {
        "cveID": cve,
        "vendorProject": "v",
        "product": "p",
        "vulnerabilityName": "n",
        "dateAdded": "2026-12-01",
        "shortDescription": "d",
        "requiredAction": "a",
        "dueDate": "2026-12-04",
        "knownRansomwareCampaignUse": "Unknown",
        "cwes": ["CWE-79"],
    } | changes


def cve_record(
    cve: str,
    score: float,
    exploitation: str | None = None,
    automatable: str = "no",
    impact: str = "total",
) -> dict[str, Any]:
    options = [
        {"Exploitation": exploitation},
        {"Automatable": automatable},
        {"Technical Impact": impact},
    ]
    ssvc = {"other": {"type": "ssvc", "content": {"options": options}}}
    return {
        "cveMetadata": {"cveId": cve, "state": "PUBLISHED"},
        "containers": {
            "cna": {"metrics": [{"cvssV3_1": {"baseScore": score}}]},
            "adp": [
                {
                    "providerMetadata": {"shortName": "CISA-ADP"},
                    "metrics": [ssvc] if exploitation else [],
                }
            ],
        },
    }


def save_cve_changes(data: Path, changes: list[tuple[datetime, dict[str, Any]]]) -> None:
    lines = [
        json.dumps(
            {
                "commit": f"c{n}",
                "committed_at": when.isoformat(),
                "path": "p",
                "blob": f"b{n}",
                "record": json.dumps(record),
            }
        )
        for n, (when, record) in enumerate(changes)
    ]
    last = changes[-1][0]
    RawStore(data / "raw").save(
        source="cve",
        source_version="c-last",
        source_date=last.date(),
        run_id="run-1",
        filename="c-last.jsonl.zst",
        content=zstd.compress("\n".join(lines).encode()),
        known_at=last,
        fetched_at=last,
    )


def save_kev(data: Path, when: datetime, items: list[dict[str, Any]]) -> None:
    RawStore(data / "raw").save(
        source="kev",
        source_version=f"commit-{when:%Y%m%d}",
        source_date=when.date(),
        run_id="run-1",
        filename="kev.json",
        content=json.dumps({"vulnerabilities": items}).encode(),
        known_at=when,
        fetched_at=when,
    )


def save_epss(data: Path, noon: datetime, scores: dict[str, float]) -> None:
    lines = [f"#model_version:v2026.06.15,score_date:{noon:%Y-%m-%dT%H:%M:%SZ}"]
    lines += ["cve,epss,percentile", *(f"{cve},{score},0.5" for cve, score in scores.items())]
    RawStore(data / "raw").save(
        source="epss",
        source_version=f"{noon:%Y-%m-%d}",
        source_date=noon.date(),
        run_id="run-1",
        filename=f"epss_scores-{noon:%Y-%m-%d}.csv.gz",
        content=gzip.compress("\n".join(lines).encode()),
        known_at=noon,
        fetched_at=noon,
    )


def truncate_lake(source: Path, target: Path, cutoff: datetime) -> None:
    """A lake that holds only what was public before the cutoff."""
    tables = (
        "bronze.kev_snapshot",
        "bronze.epss_daily",
        "bronze.cve_change",
        "bronze.asset_component",
        "bronze.osv_match",
        "ops.manifest",
    )
    with duckdb.connect(str(target)) as connection:
        connection.execute("install iceberg; load iceberg")
        connection.execute(f"attach '{source}' as full_lake (read_only)")
        connection.execute("create schema bronze; create schema ops")
        for table in tables:
            connection.execute(
                f"create table {table} as select * from full_lake.{table} where known_at < ?",
                [cutoff],
            )
