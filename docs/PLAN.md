# Exploit-Risk Lakehouse: plan

Status: approved 2026-12-24. Decisions and their trade-offs are in `docs/adr/`.

The project started from an empty folder. The guiding choice is to **publish the backtest from your laptop first, then build AWS.**

## Your answers (Dec 24)
1. No fixed date, so the 12-week order below stands.
2. The inventory is a public stand-in, confirmed by you: **Apache Superset 6.0.0**, from its pinned `requirements/base.txt`. Today OSV matches 24 of its 148 packages, with 127 GitHub advisories. It is treated as internet-facing, and the README will say it is an example, not a system you run. `config/assets.yml` lets you swap in your own project later.
3. The final number waits until late March, with a preliminary one in week 7.
4. The repo is public from day one, so standard Actions runners are free.
5. AWS is a separate, empty account in us-east-1.
6. Python 3.14: yes, see Versions.
7. The API is in Go instead of FastAPI. It sits in Milestone 7, after the core is published. The Rust TUI is cut.

## What I re-checked on Dec 24
- **KEV reproduces:** 1,867 entries now, 119 ransomware flips, 6 removals, 1 invalid JSON commit, `forensicTriage` first seen 2026-09-01, 242 additions in your window.
- **EPSS reproduces:** 9 missing days, and v5 (`v2026.06.15`) starts in the 2026-06-15 file. The mirror repo only began in February 2026, so its commits can't prove older files were never restated.
- **Your 0.10 rule, EPSS only:** it caught 29 of the 164 additions that had a score the day before (18%). 78 had no score. It flags about 17,300 of 378,600 CVEs (4.6%) on a median day. Percentile >= 0.95 also caught 29.
- **BOD 26-04 clock, resolved:** footnote 6 starts it at the earlier of the KEV listing or the agency identifying the CVE on the asset. Days are calendar days. I found no default for missing SSVC.
- **CVE history:** dated releases still hold nightly full zips (537 MB in June, 712 MB now) and small daily deltas. I checked samples, not every day.
- **CVE terms:** the SPDX copy allows derivative works if you include MITRE's copyright notice and the licence. cve.org itself did not render, so confirm there.
- **NVD:** 5 requests per 30 s without a key, 50 with one, 120-day windows (from search results, not the rendered docs).
- **Not re-checked:** your 53 unpublished, 38 of 189, SSVC coverage and NVD enrichment claims. Milestone 2 tests the first three.

## The 3 weakest points
1. **The headline comes too late.** It sits behind AWS, silver and OSV in a project of about 84 hours. *Change:* backtest third, all local. AWS then hosts something already proven.
2. **"How many were flagged" is only half a metric.** Flagging everything scores 100%. 38 of 189 also has a 95% interval of about 15% to 26%, and the rule changed after you saw results. *Change:* report the share caught and the number of CVEs flagged per day, against simple baselines (CVSS >= 9.0, EPSS alone, SSVC alone). Freeze the rules in git, then score later KEV additions separately.
3. **Source dates are not knowledge dates.** KEV edited `dateAdded` 4 times, 49 additions reached git a day or more after it, and the CVE Program rewrote record dates in February 2026. *Change:* every row carries `known_at`, the time we can show it was public.

## Smaller changes to your decisions
- **"Unknown" becomes a flag, not a tier.** As a tier it would swallow most pre-2024 CVEs and hide a CVSS 9.8 with no SSVC. Tiers: Exploited, Likely, Severe, Backlog, plus `ssvc_missing`.
- **DuckDB is the only dbt engine until the backtest ships.** Athena comes in Milestone 4. Its CI schema runs nightly and on a PR label, not on every push. Trade-off: dialect errors surface later.
- **EPSS is stored once, in bronze.** Silver is a view, because a second copy adds cost and no meaning.
- **Go stays out of the pipeline.** Everything that ingests, models or scores data is Python and SQL. The project must be complete without the API.
- **Drop NVD.** Nothing in either question needs it.
- **No hosted daily run before AWS.** Actions runners keep no state. Until then a local command catches up on missed days, and a scheduled Action only checks for source changes. The sources keep history, so nothing is lost.

## Architecture and data flow
- Source → Python extractor → immutable raw file + manifest row → Python parser → Iceberg bronze (PyIceberg) → dbt silver and gold → Parquet extract → Streamlit. Later: Parquet extract → Go API.
- Local: files on disk, a SQLite Iceberg catalog, dbt-duckdb. AWS: S3, Glue, dbt-athena. PyIceberg supports both catalogs, so extractors and parsers change only by config.
- Raw path: `raw/<source>/<source_date>/<run_id>/<file>`. A rerun adds a `run_id`. The manifest marks which run is current.
- PyIceberg `overwrite` with a date filter makes reloads safe. dbt-athena has no `insert_overwrite` for Iceberg, so dbt tables are full rebuilds or `merge`.

## Tables (grain → key)
- `ops.manifest`: one fetched file → `run_id, source, source_version`. Has `known_at, fetched_at, sha256, path, status, row_count`.
- `bronze.kev_snapshot`: one CVE per KEV commit → `commit_sha, cve_id`. Has `known_at, date_added, due_date, ransomware_use, forensic_triage, extra_json, run_id`.
- `bronze.epss_daily`: one CVE per day → `score_date, cve_id`. Has `epss, percentile, model_version, known_at, run_id`. Partitioned by month.
- `bronze.cve_change`: one changed record per commit → `cve_id, known_at`. Has `state, date_published, cvss_version, cvss_score, ssvc_exploitation, ssvc_automatable, ssvc_technical_impact, record_sha256, run_id`.
- `silver.kev_history` and `silver.cve_history`: one version of a CVE → `cve_id, valid_from`. Have `valid_to, is_current`; KEV adds `is_listed`, so a removal closes one row and opens another.
- `silver.dim_cve`: one CVE → `cve_id`. The current rows of `cve_history`.
- `silver.asset_component`: one package on one asset → `asset_id, purl, valid_from`. Has `version, is_exposed`.
- `silver.component_vuln`: one match → `asset_id, purl, osv_id, cve_id`. Has `first_matched_at`, which starts the BOD clock if it precedes the KEV listing.
- `gold.cve_signal`: one CVE per day → `as_of_date, cve_id, rule_version`. Has `tier, reason, ssvc_missing`.
- `gold.asset_deadline`: one CVE per asset per day → `as_of_date, asset_id, cve_id`. Has `bod_outcome, clock_start, due_date, ssvc_assumed`.
- `gold.backtest_event`: one KEV addition per rule → `rule_version, cve_id, kev_known_at`. Has `cutoff, outcome` (caught, missed, not published).
- `gold.backtest_workload`: one day per rule → `rule_version, as_of_date`. Has `flagged_count, total_count`.

BOD table: load `data/json/decision_tables/cisa/cisa_bod_26_04_1_0_0.json` from CERTCC/SSVC, pinned to a commit. When SSVC is missing, my default is worst case for KEV entries and best case otherwise, always marked `ssvc_assumed`. Worst case for everything would put every exposed match on a 3-day deadline.

## How "as of date X" avoids leaks
- One dbt macro, `as_of(table, cutoff)`, returns rows with `known_at < cutoff`. Backtest models may not read history any other way.
- `known_at` is the commit time for KEV, the file's header timestamp for EPSS and the commit time for CVE and SSVC. SSVC's own timestamp is stored but never used as a filter.
- The cutoff is 00:00 UTC on the earlier of `dateAdded` and the first commit that shows the entry. That is slightly strict, which errs against our own result.
- CVE state comes from the CVE List's git history since 2026-06-14: the full list at the first commit, then every change with its commit time. The daily zips were tested first and miss late-evening changes (ADR 2).
- **Leak test:** delete every row with `known_at >= cutoff`, rerun, and require identical results.
- EPSS versions are never mixed. The window starts 2026-06-16, so every day-before score is v5.
- The write-up says plainly that KEV listing is not first exploitation, and shows unpublished CVEs separately instead of dropping them.

## Repo structure
- `src/vulnlake/`: `extract/`, `parse/`, `lake/` (catalog, tables, loads), `raw_store.py`, `manifest.py`, `cli.py`
- `dbt/`: `models/silver`, `models/gold`, `macros/as_of.sql`, `tests/`
- `config/rules/v1.yml` (frozen signal rules), `config/bod.yml` (clock and missing-SSVC default), `config/assets.yml` (inventory)
- `tests/unit`, `tests/integration`, `tests/fixtures`; `infra/` (Terraform); `apps/dashboard` (Streamlit), `apps/api` (Go); `airflow/`; `docs/`; `.github/workflows/`

## Versions
- **Python 3.14**, dbt-core 1.12.8, dbt-athena 1.11.3, dbt-duckdb 1.12.0, DuckDB 2.0.1, PyIceberg 0.12.0, PyArrow 26.0.1, Airflow 3.4.1.
- I installed all of these except Airflow together on 3.14 on your Mac, in a scratch folder. A dbt-duckdb build passed, and DuckDB read an Iceberg table that PyIceberg wrote.
- **Weak spot:** dbt-athena declares support only up to 3.13. It imports on 3.14, but I have not run it against Athena. Milestone 4 starts with that check, and the fallback is 3.13, where the same tests pass.
- `mmh3` (needed by dbt-athena) has no usable wheel for 3.13 or 3.14, so it compiles at install and needs a C++ compiler. It built cleanly here.
- Airflow officially supports 3.14 and its dependencies resolve there. It gets its own environment.
- Keep PyArrow below 27, because Streamlit 1.69 requires it.
- Go API: `duckdb-go` v2.20001.0, which bundles the same DuckDB 2.0.1. It needs cgo, so a C compiler. Your Go is 1.25.5 and the latest is 1.27.5, so upgrade before Milestone 7. The API was built later, in Milestone 7.

## Milestone 1: KEV and EPSS, local (about 22 h, weeks 1 to 3)
Built on 2026-12-24. Every local acceptance check below passed on live data. CI runs on every push to `main` and every pull request.
- **1.1 Skeleton, 2 h.** Files: `pyproject.toml`, `.python-version`, `uv.lock`, `ci.yml`, `cli.py`. Tests: CLI smoke test. Accept: a clean install plus ruff, mypy and pytest pass on 3.14 in CI.
- **1.2 Raw store and manifest, 3 h.** Files: `raw_store.py`, `manifest.py`. Tests: refuses to overwrite, rerun gets a new `run_id`, hash matches. Accept: two runs leave two files and one marked current.
- **1.3 KEV history extractor, 3 h.** Files: `extract/kev.py`. Tests: invalid JSON is quarantined, a network failure leaves no partial file. Accept: all 368 commits up to `2907ab2` are recorded, 1 of them quarantined.
- **1.4 KEV bronze, 3 h.** Files: `parse/kev.py`, `lake/catalog.py`, `lake/tables.py`. Tests: an unknown field loads into `extra_json` and warns, a missing required field fails. Accept: the latest snapshot has 1,867 rows.
- **1.5 EPSS extractor, 3 h.** Files: `extract/epss.py`. Tests: header parsing, known gap versus new gap, retry. Accept: 2026-06-01 to today is fetched, and older dates work with the same command.
- **1.6 EPSS bronze, 2 h.** Files: `parse/epss.py`, `lake/load_epss.py`. Tests: scores within 0 to 1, one model version per file, reload is idempotent. Accept: loading a day twice leaves the row count unchanged.
- **1.7 dbt and KEV SCD2, 3 h.** Files: `dbt_project.yml`, `profiles.yml`, `silver/kev_history.sql`. Tests: no overlapping versions, current rows equal the latest snapshot. Accept: replay to `2907ab2` gives 119 flips and 6 removals.
- **1.8 Proof queries, 1 h.** Files: `dbt/analyses/m1_proof.sql`. Tests: the query runs in CI on fixtures. Accept: it shows the v5 switch on 2026-06-15 and CVE-2023-20867 going Unknown to Known on 2026-12-16.
- **1.9 Daily command and source check, 2 h.** Files: `cli.py`, `source_check.yml`. Tests: catches up after a 3-day gap. Accept: one command brings a stale copy up to date, and the scheduled check fails on a changed schema.

## Later milestones (outline)
- **2. CVE List, SSVC and `as_of`, local (12 h, weeks 4 to 5).** The first task is a 2-hour check that baseline plus deltas matches a later full zip. If it fails, use git history. Done: every KEV entry is in `dim_cve`, dbt build is green and the leak test passes.
  - Built on 2026-12-24. The delta check failed, so git history is used (ADR 2). On live data the replay equals the current CVE List for all 453,790 records, every KEV entry is in `dim_cve`, and the leak test holds at 2026-09-15 across 391,581 CVEs.
  - Research claims checked: 53 KEV additions in the window were unpublished the day before (confirmed). SSVC covers 91.7% of published 2026 CVEs, 23.7% of 2021. The window has 245 additions, not 242, when entries that CISA later removed or re-dated are counted.
- **3. Backtest and preliminary write-up (10 h, weeks 6 to 7).** Freeze `rules/v1.yml` before running. Done: a clean clone gives the same number from one command.
  - Built on 2026-12-24. A clean clone rebuilt everything from the internet in about 9 minutes and wrote byte-identical result files. The preliminary result is in `docs/backtest/README.md`. The final number still needs listings from 2026-12-25 on.
- **4. Terraform, bronze on AWS, Athena, hosted daily run (12 h, weeks 7 to 9).** Start by running dbt-athena on 3.14 against one real table. GitHub OIDC, a $5 budget alert. Done: applies on a clean account, and Athena and DuckDB agree on row counts and the backtest number.
  - Applied on 2026-12-24. dbt-athena works on Python 3.14, and no model SQL had to change. All 13 tables and the backtest result are the same in DuckDB and Athena (`vulnlake compare`). A full build takes about 45 seconds and scans about 2 GB. The first hosted run (GitHub Actions, limited role, empty machine) passed on 2026-12-25 in 13 minutes, and both lakes were still the same afterwards. Milestone 4 is done.
- **5. OSV match, signal, deadlines (8 h, weeks 9 to 10).** Match the Superset lockfile through OSV's API instead of writing our own version logic, and merge duplicate advisories by CVE. Done: the list can be worked through in a day.
  - Built on 2026-12-24, before Milestone 4, because it needs no AWS. 127 CVEs in 24 packages become 24 ordered upgrades, 1 overdue. All 127 deadlines matched a separate calculation from the raw files. Example: `docs/worklist-superset.md`.
  - `gold.cve_signal` covers only CVEs matched to an asset. Every CVE on every day would be about 75 million rows that nothing reads.
- **6. Airflow, dashboard, README, final number (8 h, weeks 11 to 12).** Done: 7 unattended days, a real cost table, and the post-freeze result published.
  - The Parquet extract, dashboard and README were built on 2026-12-24. The Airflow DAG is built, tested and ran once by hand on live data. It runs on a server on AWS since 2026-12-25, and on a shared server with its own local lake. Still open: the 7 unattended days, the cost table (needs AWS) and the final number (late March 2027).
- Milestones 1 to 6 total 72 h of about 84 h, which leaves 12 h of slack.
- **7. Go API (optional, after week 12, not in the 72 h).**
  - Read-only, over the Parquet extract. `GET /v1/cves/{id}?as_of=`, `GET /v1/assets/{id}/worklist?as_of=`, `GET /v1/backtest`, `GET /healthz`. It serves dates in the extract and never recomputes a tier or deadline, so the rules live only in dbt.
  - Tests: Go handler tests on a small fixture extract, checked against an OpenAPI file.
  - Done: the API and a direct DuckDB query return the same worklist for the same date.
  - Rough guess: 8 to 10 h.
  - Built on 2026-12-24. On live data it matched direct DuckDB queries for all 127 worklist rows and for 200 random CVEs on random dates. The backtest summary is written by Python into the extract, so Go computes no interval.

## Test strategy
- **Unit:** parsers against small saved fixtures, including the real broken KEV commit. No network in PR tests.
- **Data:** dbt tests for keys, accepted values, version overlap and freshness.
- **Replay:** rebuild from raw twice and compare hashes. Leak test on every PR.
- **Backtest:** a hand-worked set of about 10 CVEs with known answers, covering removed, unpublished and unscored cases.
- **Cross-engine:** the same row counts and headline number from DuckDB and Athena.

## Top risks
- **CVE deltas have gaps.** Confirmed on 2026-12-24, so CVE history comes from git instead (ADR 2).
- **A small sample gets over-read.** Always publish the interval and the workload beside the rate.
- **Sources change shape.** Keep raw, allow new fields, alert, and never fail silently.
- **EPSS has no explicit licence that I found.** Publish hashes and a download script, not the files. Attribute FIRST and Empirical Security.
- **Airflow on 4 GB is the recommended minimum.** Run it with LocalExecutor and keep backfills off that server.
- **Python 3.14 is ahead of dbt-athena.** Checked first in Milestone 4, with 3.13 as the fallback.
- **Time.** The cut list below is in order, so there is nothing to debate when it happens.

## Cost estimate (us-east-1)
- Storage: about 6 GB raw + 5 GB bronze + 3 GB silver and gold = 14 GB × $0.023 = **$0.32 a month**.
- Writes: about 20,000 requests × $0.005 per 1,000 = **$0.10 a month**.
- Athena: about 130 GB scanned a month × $5 per TB = **$0.65 a month**. Each query bills at least 10 MB.
- Glue Data Catalog: **$0**, under the free first million objects and requests.
- Total about **$1.07 a month**. Three months plus one $24 Lightsail server (4 GB) is about **$27**.
- The sizes are my estimates. Keeping every nightly CVE zip would add about 21 GB a month, so we keep one baseline plus deltas.

## Cut list, first to go
1. Milestone 7, the Go API
2. The nightly Athena CI schema (run it by hand before a release)
3. EPSS history before June 2026
4. Streamlit, replaced by a static results page
5. The Airflow server, replaced by local Airflow with Actions still running daily

Never cut: `known_at`, the leak test, the workload metric, the one-command rerun.

## Approvals
Ask before any git push, any AWS change, or anything that costs money.

## Sources
- [BOD 26-04](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk), [CERT/CC table](https://certcc.github.io/SSVC/howto/cisa_response/), [KEV data](https://github.com/cisagov/kev-data), [EPSS mirror](https://github.com/empiricalsec/epss_scores), [CVE List](https://github.com/CVEProject/cvelistV5)
- [CVE terms, SPDX copy](https://spdx.org/licenses/cve-tou.html), [OSV data and licences](https://google.github.io/osv.dev/data/), [NVD API](https://nvd.nist.gov/developers/start-here), [EPSS at FIRST](https://www.first.org/epss/)
- [dbt-athena](https://docs.getdbt.com/reference/resource-configs/athena-configs), [dbt-duckdb](https://github.com/duckdb/dbt-duckdb), [PyIceberg](https://py.iceberg.apache.org/api/), [Superset lockfile](https://github.com/apache/superset/blob/6.0.0/requirements/base.txt), [duckdb-go](https://github.com/duckdb/duckdb-go), [Airflow requirements](https://airflow.apache.org/docs/apache-airflow/stable/installation/prerequisites.html)
- [Athena pricing](https://aws.amazon.com/athena/pricing/), [Glue pricing](https://aws.amazon.com/glue/pricing/), [Lightsail pricing](https://aws.amazon.com/lightsail/pricing/); S3 rates come from the AWS price list file
