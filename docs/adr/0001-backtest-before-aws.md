# 1. Publish the backtest before building AWS

Status: accepted, 2026-12-24

**Context.** The backtest is the headline deliverable, but it was planned fifth, after AWS, silver and OSV. The budget is about 84 hours.

**Decision.** Build KEV, EPSS, CVE List and the backtest locally first (Milestones 1 to 3). AWS is Milestone 4.

**Why.** If time runs out, a published result without AWS is still a finished project. AWS without a result is not.

**Trade-offs.** Athena dialect problems surface later. There is no hosted daily run until Milestone 4, because Actions runners keep no state. A local command catches up on missed days, which works because the sources keep their history.
