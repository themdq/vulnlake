# 2. Filter history by `known_at`, not by source dates

Status: accepted, 2026-12-24

**Context.** Source dates are not proof of what was public. KEV has edited `dateAdded` 4 times, 49 additions reached git a day or more after their `dateAdded`, and the CVE Program rewrote record dates in February 2026.

**Decision.** Every bronze row has `known_at`: commit time for KEV, header timestamp for EPSS, commit time for CVE and SSVC. EPSS files whose header gives only a date, or that have no header, count as known at 23:59:59 that day. Backtest models read history only through the dbt macro `as_of(table, cutoff)`, which returns `known_at < cutoff`. History tables use `valid_from` for the same check, and `valid_to` and `is_current` are never selected, because they reveal later events. The cutoff is 00:00 UTC on the earlier of `dateAdded` and the first commit that shows the entry.

**Why.** It makes leaks testable: delete every row at or after the cutoff, rerun, and the result must not change.

**Trade-offs.** The cutoff can discard a few hours of real knowledge, which errs against our own result. The first fetch of the CVE List's git history since 2026-06-14 is large.

**Tested and rejected: daily CVE zips.** The plan was one full zip plus each day's last delta. Replaying 2026-06-14 left 10 records different from the next full zip, out of 465 changed that day. Most had changed after the last hourly delta, so no delta contains them, and the gap would recur daily. Also, a zip named for a date holds the start of that day, not its end. A git fetch limited to recent history avoids both problems and gives exact commit times.

**Rejected.** Filtering on SSVC's own timestamp or the CVE's published date, because both can change after the fact.
