# Exploit-Risk Lakehouse

Answers two questions: which CVEs matter for a software inventory today, and what was publicly known about a CVE on a past date. The headline deliverable is a reproducible backtest against CISA KEV.

- Plan and milestones: `docs/PLAN.md`. Decisions: `docs/adr/`.
- Status: Milestone 1. Task 1.1 (skeleton) is built. Next is 1.2, the raw store and manifest.

## Ask first
- Any git push.
- Any AWS change, including `terraform apply`.
- Anything that costs money.

## Commands
- Install: `uv sync`
- Test: `uv run pytest`
- Lint and format: `uv run ruff check .` and `uv run ruff format --check .`
- Types: `uv run mypy` (checks `src` and `tests`)

Not built yet (tasks 1.7 and 1.9):
- Models: `uv run dbt build --project-dir dbt --profiles-dir dbt --target local`
- Catch up on missed days: `uv run vulnlake daily`

## Data rules
- Never overwrite or edit raw files. A rerun gets a new `run_id`.
- Every bronze row has `known_at` and `run_id`.
- Backtest models read history only through the `as_of` macro. Never filter on `dateAdded`, a CVE's published date or SSVC's own timestamp instead.
- Never compare EPSS scores across `model_version`.
- Missing SSVC is its own state. It never means "no exploitation".
- Allow new source fields and warn about them. Fail on missing required fields. Quarantine invalid files and record them.
- PyIceberg writes are append or overwrite by date filter, not upsert.
- KEV history is SCD2 built in SQL. No dbt snapshots.
- Never edit a frozen file in `config/rules/`. Add a new version.
- Every published catch rate comes with its interval and the number of CVEs flagged per day.
- KEV listing is not first exploitation. Say so wherever results appear.

## Code conventions
- Python 3.14, typed, checked with ruff and mypy.
- Ingestion, modelling and scoring are Python and SQL only. The Go API only serves results.
- Parse JSON in Python, not in SQL, so models run on DuckDB and Athena.
- Store and compare timestamps in UTC.
- Extractors only fetch and save. Parsers only read raw files. Keep them separate.
- Everything runs locally before it touches AWS.

## Tests
- New behaviour comes with a test. PR tests use fixtures and no network.
- Every dbt model has key tests. History tables also have an overlap test.
- The leak test must pass on every PR: removing rows at or after the cutoff must not change results.

## Scope
- Out: a standalone BOD 26-04 CLI, exploit code, scanners, Kubernetes, streaming, LLM features.
- No employer or client code, data or schemas.
- No secrets in the repo. CI reaches AWS through OIDC.
- Do not republish EPSS files. Publish hashes and a download script, and credit FIRST and Empirical Security.
- When behind schedule, follow the cut list in `docs/PLAN.md` in order.
