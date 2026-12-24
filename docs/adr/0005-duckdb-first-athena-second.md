# 5. DuckDB first, Athena from Milestone 4

Status: accepted, 2026-12-24

**Context.** Running dbt on two engines means two SQL dialects.

**Decision.** dbt-duckdb is the only engine until the backtest is published. dbt-athena joins in Milestone 4, with a temporary Athena schema in CI that runs nightly and on a PR label. Parse JSON in Python so models stay portable. The dashboard and API read a Parquet extract, not Athena.

**Why.** Local runs are free and fast, and they keep early work on the data rather than the dialect. Athena shows the same models work on AWS.

**Trade-offs.** Dialect errors show up later than they would with a check on every push. dbt-athena has no `insert_overwrite` for Iceberg, so models are full rebuilds or `merge`.

**Check.** Both engines must return the same row counts and the same backtest number.
