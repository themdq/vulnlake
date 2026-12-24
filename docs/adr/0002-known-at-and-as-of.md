# 2. Filter history by `known_at`, not by source dates

Status: accepted, 2026-12-24

**Context.** Source dates are not proof of what was public. KEV has edited `dateAdded` 4 times, 49 additions reached git a day or more after their `dateAdded`, and the CVE Program rewrote record dates in February 2026.

**Decision.** Every bronze row has `known_at`: commit time for KEV, header timestamp for EPSS, release publish time for CVE and SSVC. Backtest models read history only through the dbt macro `as_of(table, cutoff)`, which returns `known_at < cutoff`. The cutoff is 00:00 UTC on the earlier of `dateAdded` and the first commit that shows the entry.

**Why.** It makes leaks testable: delete every row at or after the cutoff, rerun, and the result must not change.

**Trade-offs.** The cutoff can discard a few hours of real knowledge, which errs against our own result. CVE history relies on one full zip plus daily deltas, which must be checked against a later full zip first. The fallback is git history.

**Rejected.** Filtering on SSVC's own timestamp or the CVE's published date, because both can change after the fact.
