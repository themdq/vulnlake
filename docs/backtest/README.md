# Would common rules have flagged CISA's KEV additions the day before?

Preliminary, 2026-12-24. The current numbers are in [v1.md](v1.md).

## Result so far

From 2026-06-16 to 2026-12-23, CISA listed 249 CVEs for the first time. 54 of them had not been published as CVEs before the day they were listed, so no rule could have flagged them. Of the other 195:

- **CVSS >= 9.0 caught 104 (53%, 95% interval 46% to 60%)** and flagged about 21,200 CVEs on a typical day.
- **Our combined signal caught 39 (20%, 15% to 26%)** and flagged about 29,200.
- **EPSS >= 0.10 caught 30 (15%, 11% to 21%)** and flagged about 16,000.
- **SSVC, active or automatable with a proof of concept, caught 10 (5%, 3% to 9%)** and flagged about 13,800.

The rule we designed did worse than the simplest one. It caught fewer listings and asked for more work. We froze it before running this, so it stays as version 1 and the final test will judge it unchanged.

## Why this might be

These are explanations to test, not findings.

- **Many listings are new.** 81 of the 195 had been published for a week or less at the cutoff. 26 had no EPSS score yet, and 30 had no SSVC assessment. A CVSS score often comes with the CVE itself.
- **CISA may favour severe CVEs.** If severity influences what gets listed, CVSS looks better here than it would against real attacks.
- **SSVC follows evidence.** It is marked `active` once exploitation is known, which can be the same day as the listing.

## What this does not show

- KEV listing is not first exploitation. This measures agreement with CISA's list, not detection of attacks.
- It does not show that CVSS is the better way to prioritise. No rule here was cheap: each flagged at least 13,800 CVEs a day across all software. A real inventory narrows that first.
- These listings came before the rules were frozen, and some results had been seen. The fair test uses only listings from 2026-12-25 on.

## How it is kept honest

- Every row has the time it became public. The rules see only what was public before midnight UTC on the day of listing.
- A test deletes everything public after the cutoff and requires the same results.
- A listing counts only once CISA's commit of it is public by the end of the last day, so the pinned inputs always contain it.
- A report is refused if a listing's day has no EPSS file for the day before.
- The numbers were recomputed from the raw files by a separate script that shared no code with the pipeline. All of them matched.

## Run it yourself

    uv sync
    uv run vulnlake backtest

The first run downloads about 1.7 GB and needs git and a C compiler. The exploratory numbers should match exactly. Compare `v1-inputs.csv` to see whether a source has changed.

Data: KEV and SSVC from CISA, CVE records from the CVE Program, and EPSS from FIRST and Empirical Security.
