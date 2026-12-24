# 9. Superset as the example inventory, and no NVD

Status: accepted, 2026-12-24

**Context.** There is no personal project to use as an inventory yet. NVD was optional.

**Decision.** Use Apache Superset 6.0.0's pinned `requirements/base.txt`, treated as internet-facing. Match versions through OSV's API and merge duplicate advisories by CVE. Assets are listed in `config/assets.yml`. Drop NVD.

**Why.** On 2026-12-24 OSV matched 24 of its 148 packages, enough to need prioritizing. OSV already handles version ranges, which are easy to get wrong. Neither project question needs NVD.

**OSV history starts with us.** OSV has no public history of matches, so a match is known from our first fetch, 2026-12-24. Snapshots are saved only when something changes. The backtest does not use OSV.

**Trade-offs.** It is an example, not a system we run, and the README must say so. Advisories without a CVE ID cannot be joined to KEV, EPSS or SSVC, so they are counted and listed separately.
