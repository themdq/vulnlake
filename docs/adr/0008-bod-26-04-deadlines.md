# 8. BOD 26-04 clock and missing-SSVC default

Status: accepted, 2026-12-24

**Context.** Deadlines depend on the asset, so they are separate from the global signal. Footnote 6 of the directive starts the clock at the earlier of the KEV listing or the agency identifying the CVE on the asset. I found no default for missing SSVC.

**Decision.**
- Load CERT/CC's `cisa_bod_26_04_1_0_0.json`, pinned to a commit. Do not retype the table.
- `clock_start` is the earlier of the KEV listing and `first_matched_at`. Days are calendar days.
- When SSVC is missing, assume the worst case for KEV entries and the best case otherwise. Always set `ssvc_assumed`.
- The missing-SSVC default is a setting in `config/bod.yml`.
- If a CVE becomes more urgent later, the due date moves but the clock start does not.

**Why.** Assuming the worst for everything would put every exposed match without SSVC on a 3-day deadline, and nobody could work through that list.

**Trade-offs.** The best-case default can understate risk for CVEs outside KEV. An old KEV entry on a newly added asset is overdue at once, which follows the directive's wording.

**CISA's own due date can differ.** KEV gives one date per CVE without knowing the asset. For CVE-2026-111497 (Brotli) it is 2026-11-10, 14 days after listing. The table gives 3 days for an internet-facing asset, so ours is 2026-10-30.

**Limit.** This is our reading of the directive, not compliance advice.
