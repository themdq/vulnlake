"""One day of EPSS scores to rows."""

import gzip
import logging
import re

import pyarrow as pa
import pyarrow.compute as pc
from pyarrow import csv

from vulnlake.lake.tables import EPSS_DAILY
from vulnlake.manifest import ManifestEntry

logger = logging.getLogger(__name__)

_HEADER = re.compile(rb"#model_version:([^,\s]+),score_date:(\d{4}-\d{2}-\d{2})")


def parse(content: bytes, entry: ManifestEntry) -> pa.Table:
    label = f"epss {entry.source_version}"
    text = gzip.decompress(content)
    model_version = "v1"  # the only model whose files had no header line
    if text.startswith(b"#"):
        header, text = text.split(b"\n", 1)
        match = _HEADER.match(header)
        if not match:
            raise ValueError(f"{label}: cannot read the header {header[:100]!r}")
        model_version = match[1].decode()
        if match[2].decode() != entry.source_date.isoformat():
            raise ValueError(f"{label}: the file is for {match[2].decode()}")

    types = {"cve": pa.string(), "epss": pa.float64(), "percentile": pa.float64()}
    scores = csv.read_csv(
        pa.BufferReader(text), convert_options=csv.ConvertOptions(column_types=types)
    )
    columns = set(scores.column_names)
    if missing := {"cve", "epss"} - columns:
        raise ValueError(f"{label}: missing columns {', '.join(sorted(missing))}")
    if unknown := columns - types.keys():
        logger.warning("%s: unknown columns ignored: %s", label, ", ".join(sorted(unknown)))

    count = len(scores)
    if count == 0:
        raise ValueError(f"{label}: no scores")
    if pc.count_distinct(scores["cve"]).as_py() != count:
        raise ValueError(f"{label}: duplicate CVEs")
    for name in {"epss", "percentile"} & columns:
        column = scores[name]
        low, high = pc.min_max(column).as_py().values()
        if column.null_count or low < 0 or high > 1:
            raise ValueError(f"{label}: {name} must be between 0 and 1 and never missing")

    return pa.table(
        {
            "score_date": pa.repeat(pa.scalar(entry.source_date, pa.date32()), count),
            "cve_id": scores["cve"],
            "epss": scores["epss"],
            "percentile": scores["percentile"]
            if "percentile" in columns
            else pa.nulls(count, pa.float64()),
            "model_version": pa.repeat(model_version, count),
            "known_at": pa.repeat(
                pa.scalar(entry.known_at, EPSS_DAILY.schema.field("known_at").type), count
            ),
            "run_id": pa.repeat(entry.run_id, count),
        },
        schema=EPSS_DAILY.schema,
    )
