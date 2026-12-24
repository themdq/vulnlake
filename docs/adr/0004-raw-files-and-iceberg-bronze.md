# 4. Immutable raw files, then Iceberg bronze through PyIceberg

Status: accepted, 2026-12-24

**Context.** Results must be reproducible from raw, and the same code must run on a laptop and on AWS.

**Decision.**
- Raw files live at `raw/<source>/<source_date>/<run_id>/` and are never overwritten. Each has a small manifest file beside it, and the current run is the last good fetch of each source version. `ops.manifest` is a queryable copy with row counts, written on load.
- Python parses the JSON. PyIceberg appends, or overwrites by date filter. No upserts.
- The catalog is SQLite locally and Glue on AWS, chosen by config.
- EPSS is stored once, in bronze, partitioned by month and always with `model_version`. Silver is a view.

**Why.** An overwrite by date can be rerun safely and is easy to explain. An upsert hides which run produced a row.

**Trade-offs.** Raw storage grows with reruns. Monthly partitions need compaction as daily files build up. The SQLite catalog does not support concurrent writers, which is fine for one person.

**Rejected.** Keeping every nightly CVE zip, about 21 GB a month. We keep one full list plus one file of changes per day, taken from git.
