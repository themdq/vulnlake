# Exploit-Risk Lakehouse

Answers two questions: which CVEs matter for a software inventory today, and what was publicly known about a CVE on a past date. The headline deliverable is a reproducible backtest against CISA KEV.

- Plan and milestones: `docs/PLAN.md`. Decisions: `docs/adr/`.
- Status: Milestones 1 to 3 and 5, plus the dashboard, README and Airflow DAG from 6, are built and run locally on live data. The Go API (7) is built too. Rules v1 are frozen. Milestone 4 is done: the lake is on AWS, equals the local one, and `daily.yml` updates it when started by hand. Next: 7 unattended days on the Airflow server, the cost table and the final number. Ask before any AWS change.

## Ask first
- Any git push.
- Any AWS change, including `terraform apply`.
- Anything that costs money.

## Commands
- Install: `uv sync`
- Test: `uv run pytest`
- Lint and format: `uv run ruff check .` and `uv run ruff format --check .`
- Types: `uv run mypy` (checks `src`, `tests` and `apps`)
- Catch up on missed days (extract, load, dbt build): `uv run vulnlake daily`
- The same on AWS, from this machine: `uv run vulnlake --lake aws daily`, with `VULNLAKE_BUCKET` set. One writer at a time: never while the GitHub workflow or the Airflow server runs. If two overlap, one fails, and its next run repairs it.
- Get the raw files that only the bucket has: `uv run vulnlake --lake aws pull`. After any `--lake aws` command, local `load`, `daily` and `backtest` may need it. Safe to rerun.
- Single steps: `uv run vulnlake extract kev`, `uv run vulnlake extract cve` (first run about 1.1 GB and 7 minutes), `uv run vulnlake extract epss --from 2026-06-01`, `uv run vulnlake load`
- Backtest report in `docs/backtest/`: `uv run vulnlake backtest` (`--no-fetch` to skip the update)
- What was public about a CVE before a date: `uv run vulnlake as-of 2026-09-01 CVE-2023-20867`
- What to upgrade on an asset from `config/assets.yml`: `uv run vulnlake worklist superset`
- Dashboard, over the Parquet extract that `daily` writes: `uv run streamlit run apps/dashboard/app.py`
- The daily run as an Airflow DAG, in its own environment: `airflow/`. Test: `cd airflow && uv run pytest`
- The same DAG in containers on a shared server, with its own local lake: `airflow/README.md`
- Go API over the same extract: `cd apps/api && go run . -extract ../../data/extract`. Test: `go test ./...`. Contract: `apps/api/openapi.yaml`
- The same lake on AWS: `uv run vulnlake --lake aws daily` (needs `VULNLAKE_BUCKET`). Prove both lakes hold the same rows: `uv run vulnlake compare` (read-only)
- Terraform in `infra/` is applied by hand, one workspace per account. Steps, also for a new account: `infra/README.md`. Safe checks: `terraform validate` and `terraform test` (mock AWS)
- Any dbt command, with the rules passed in: `uv run vulnlake dbt build`
- Live schema check: `uv run vulnlake check-sources`

Local data lives in `data/` (git-ignored). `data/lake.duckdb` holds views over bronze and the dbt tables.

## Data rules
- Never overwrite or edit raw files. A rerun gets a new `run_id`.
- Every bronze row has `known_at` and `run_id`.
- Backtest models read history only through the `as_of` and `known_before` macros, and never select `valid_to` or `is_current`. Never filter on `dateAdded`, a CVE's published date or SSVC's own timestamp instead.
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
