# Exploit-Risk Lakehouse

A small lakehouse that answers two questions about software vulnerabilities (CVEs):

1. **Which ones matter for my software today?** It matches a lockfile to known CVEs, then orders the upgrades by deadline.
2. **What was publicly known about a CVE on a past date?** Every row has the time it became public, so the past can be replayed without hindsight.

## Main result: the simple rule won

The second question makes an honest backtest possible. For each CVE that CISA added to its Known Exploited Vulnerabilities (KEV) catalog, was it already flagged the day before?

![Share of KEV additions each rule had flagged the day before](docs/images/backtest.png)

| Rule | Caught | 95% interval | CVEs flagged on a typical day |
|---|---|---|---|
| CVSS 9.0 or higher | 104 of 195 (53%) | 46% to 60% | 21,152 |
| Combined signal, designed here | 39 of 195 (20%) | 15% to 26% | 29,197 |
| EPSS 0.10 or higher | 30 of 195 (15%) | 11% to 21% | 16,032 |
| SSVC only | 10 of 195 (5%) | 3% to 9% | 13,824 |

The combined signal lost to the simplest rule. The rules were frozen in git before the backtest was written, so that result stands.

These numbers are **preliminary**. They cover 2026-06-16 to 2026-12-23, before the freeze, and part of that period had been looked at. The fair test uses only later listings and is due in late March 2027. KEV listing is also not first exploitation, so this measures agreement with CISA's list, not detection of attacks. [Full write-up and limits](docs/backtest/README.md).

## Example worklist

Apache Superset 6.0.0's lockfile stands in for a real inventory. It is an example, not a system anyone here runs. On 2026-12-24, 127 CVEs in 24 packages became 24 ordered upgrades, with [one overdue](docs/worklist-superset.md). To use your own, edit `config/assets.yml`.

## Run it

You need [uv](https://docs.astral.sh/uv/), git and about 5 GB of disk. No cloud account.

```
uv sync
uv run vulnlake backtest                        # first run: about 1.7 GB and 10 minutes
uv run vulnlake worklist superset
uv run vulnlake as-of 2026-12-16 CVE-2023-20867
uv run streamlit run apps/dashboard/app.py
(cd apps/api && go run . -extract ../../data/extract)   # optional JSON API on port 8080
```

The API needs Go and a C compiler. Its contract is [openapi.yaml](apps/api/openapi.yaml).

`uv run vulnlake daily` catches up on any days missed since.

## How it works

```
KEV, CVE List, EPSS, OSV
  -> raw files, never changed, each with its hash and the time it became public
  -> bronze: Iceberg tables written by PyIceberg
  -> silver: full history of each CVE and KEV entry (dbt)
  -> gold: tiers, deadlines, backtest (dbt on DuckDB)
  -> Parquet extract -> dashboard and a read-only Go API
```

Decisions worth a look:

- **No hindsight.** Models read history only through two macros that need a cutoff. A test deletes everything public after the cutoff and requires the same results. [ADR 2](docs/adr/0002-known-at-and-as-of.md)
- **CVE history comes from git.** The official daily files were wrong for 10 of 465 changed records on the day checked.
- **KEV changes silently.** Its git history shows 119 ransomware flags changed after listing and 6 entries removed. [ADR 6](docs/adr/0006-kev-history-as-scd2.md)
- **Missing data is not good news.** A CVE without an SSVC assessment is marked as such. Deadlines that rest on an assumption say so. [ADR 8](docs/adr/0008-bod-26-04-deadlines.md)

All decisions are in [docs/adr](docs/adr), and the plan is in [docs/PLAN.md](docs/PLAN.md). To set up the AWS side in your own account, follow [infra/README.md](infra/README.md).

## Status

Runs locally and on AWS (S3, Glue, Athena). On 2026-12-24 both held the same rows in all 13 tables, 80 million in total, and gave the same backtest result: `uv run vulnlake compare`. Still open: a week of unattended hosted runs and the final backtest number.

## Data and credits

- KEV and SSVC: CISA. CVE records: the CVE Program. Advisories: OSV.dev.
- EPSS: FIRST and Empirical Security. Their files are not republished here, only their hashes.
- Deadline table: CERT/CC, Carnegie Mellon University, under [its licence](config/bod/LICENSE).
- Superset lockfile: Apache Software Foundation, Apache License 2.0.

Deadlines are a reading of CISA BOD 26-04, not compliance advice.
