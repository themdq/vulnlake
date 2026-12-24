# 6. Build KEV history as SCD2 from snapshots, not dbt snapshots

Status: accepted, 2026-12-24

**Context.** KEV changes without notice: 119 ransomware-flag flips and 6 removals since January 2025. One commit holds invalid JSON.

**Decision.** Load every KEV commit into `bronze.kev_snapshot`, then derive `silver.kev_history` in SQL. A removal closes the current row and opens one with `is_listed = false`. Invalid commits are quarantined and recorded.

**Why.** dbt snapshots only record what they see when they run, so they cannot rebuild the past. This table can be dropped and rebuilt from raw.

**Trade-offs.** We write and test the versioning logic ourselves. Tests cover overlapping versions and equality with the latest snapshot.

**Check.** Replay to commit `2907ab2` gives 119 flips and 6 removals.
