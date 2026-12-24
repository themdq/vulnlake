# 10. The API is in Go and only serves results

Status: accepted, 2026-12-24

**Context.** FastAPI was planned next to Airflow, the dashboard and the README in an 8-hour milestone. Go is preferred for the API.

**Decision.** Build a small read-only Go API over the Parquet extract, as optional Milestone 7. It never computes a tier or deadline. Streamlit reads the extract directly and does not depend on the API.

**Why.** Keeping the rules in dbt avoids two versions of the truth. The official `duckdb-go` driver bundles the same DuckDB version as the pipeline.

**Trade-offs.** It adds a second language and build, and the driver needs cgo. It is first on the cut list.

**Rejected.** A Rust TUI, because it adds another language and little evidence of data engineering skill.
