"""Today's work for one asset: which packages to upgrade, in what order."""

from dataclasses import dataclass, field
from datetime import date

import duckdb
from packaging.version import Version


@dataclass
class Cve:
    due: date | None
    outcome: str
    ssvc_assumed: bool
    tier: str
    reason: str | None
    fixes: set[Version] = field(default_factory=set)
    """For each advisory about it, the first fixed release after ours."""

    @property
    def upgrade_to(self) -> Version | None:
        """Advisories can disagree. The later version satisfies all of them."""
        return max(self.fixes, default=None)


@dataclass
class Package:
    name: str
    version: str
    cves: dict[str, Cve] = field(default_factory=dict)

    @property
    def due(self) -> date | None:
        return min((cve.due for cve in self.cves.values() if cve.due), default=None)

    @property
    def upgrade_to(self) -> Version | None:
        """The one release that has every fix there is."""
        return max((cve.upgrade_to for cve in self.cves.values() if cve.upgrade_to), default=None)

    @property
    def without_fix(self) -> int:
        """How many of its CVEs no release fixes yet."""
        return sum(cve.upgrade_to is None for cve in self.cves.values())

    def top_tier(self, tiers: list[str]) -> str:
        """`tiers` go from most to least urgent."""
        return min((cve.tier for cve in self.cves.values()), key=tiers.index)


@dataclass(frozen=True)
class Worklist:
    asset_id: str
    as_of: date
    packages: list[Package]
    without_cve: list[tuple[str, str, str]]
    """Package, advisory and summary. These have no KEV, EPSS or SSVC data to rank them by."""


def newest_day(connection: duckdb.DuckDBPyConnection) -> date | None:
    """There is a workload for every EPSS day, even if no asset has anything left to fix."""
    rows = connection.execute("select max(as_of_date) from gold.backtest_workload").fetchall()
    day: date | None = rows[0][0]
    return day


def days(connection: duckdb.DuckDBPyConnection) -> dict[str, list[date]]:
    """Every asset that ever had a match, and the days that can be shown for it, newest first.

    Before its first match, or while it has no packages in the inventory, there is nothing to say
    about an asset. That is not the same as nothing to upgrade. The connection must use UTC.
    """
    found: dict[str, list[date]] = {}
    for asset_id, day in connection.execute(
        """
        with matched as (
            select asset_id, min(valid_from) as first_match
            from silver.component_vuln group by asset_id
        ),
        shown as (
            select distinct m.asset_id, d.as_of_date
            from matched as m
            join gold.backtest_workload as d on d.as_of_date > m.first_match
            join silver.asset_component as c
                on c.asset_id = m.asset_id and c.valid_from < d.as_of_date
                and (c.valid_to is null or c.valid_to >= d.as_of_date)
        )
        select m.asset_id, s.as_of_date
        from matched as m left join shown as s on s.asset_id = m.asset_id
        order by m.asset_id, s.as_of_date desc
        """
    ).fetchall():
        found.setdefault(asset_id, [])
        if day is not None:
            found[asset_id].append(day)
    return found


def read(
    connection: duckdb.DuckDBPyConnection,
    asset_id: str,
    tiers: list[str],
    as_of: date | None = None,
) -> Worklist:
    """One day, or the newest there is. `tiers` go from most to least urgent.

    Without packages, nothing was left to upgrade. The connection must use UTC.
    """
    known = days(connection)
    if asset_id not in known:
        raise LookupError(
            f"no worklist for {asset_id!r}: either it is not in config/assets.yml, "
            "or no advisory ever matched it"
        )
    if as_of is None:
        as_of = newest_day(connection)
        if known[asset_id] and as_of != known[asset_id][0]:
            raise LookupError(
                f"no worklist for {asset_id!r}: it has no packages in the inventory on "
                f"{as_of}, the newest day. It last had some on {known[asset_id][0]}"
            )
    if as_of is None or as_of not in known[asset_id]:
        raise LookupError(
            f"no worklist for {asset_id!r} on {as_of or 'any day yet'}: a day must be after the "
            "first match and in the backtest, with packages in the inventory and an EPSS file for "
            "the day before. Run `vulnlake daily`"
        )
    visible = """
        from silver.component_vuln as v
        where v.asset_id = $asset and v.valid_from < $as_of
            and (v.valid_to is null or v.valid_to >= $as_of)
    """
    values = {"asset": asset_id, "as_of": as_of}
    rows = connection.execute(
        f"""
        select v.package, v.version, v.fixed_in, d.cve_id, d.due_date, d.bod_outcome,
            d.ssvc_assumed, d.tier, d.reason
        from (select v.* {visible}) as v
        join gold.asset_deadline as d
            on d.asset_id = v.asset_id and d.cve_id = v.cve_id and d.as_of_date = $as_of
        """,
        values,
    ).fetchall()
    without_cve = connection.execute(
        f"select v.package, v.osv_id, v.summary {visible} and v.cve_id is null order by 1, 2",
        values,
    ).fetchall()

    packages: dict[str, Package] = {}
    for name, version, fixed_in, cve_id, due, outcome, assumed, tier, reason in rows:
        package = packages.setdefault(name, Package(name, version))
        cve = package.cves.setdefault(cve_id, Cve(due, outcome, assumed, tier, reason))
        later = [fix for fix in map(Version, fixed_in) if fix > Version(version)]
        if later:
            cve.fixes.add(min(later))

    def urgency(package: Package) -> tuple[date, int, int, str]:
        tier = tiers.index(package.top_tier(tiers))
        return package.due or date.max, tier, -len(package.cves), package.name

    return Worklist(asset_id, as_of, sorted(packages.values(), key=urgency), without_cve)


def render(work: Worklist, tiers: list[str]) -> str:
    lines = [f"# Worklist for {work.asset_id}", ""]
    if work.packages:
        lines += _upgrades(work, tiers)
    else:
        lines.append(f"As of {work.as_of} 00:00 UTC: nothing to upgrade for a known CVE.")
    if work.without_cve:
        lines += ["", "## Advisories without a CVE", "", "Nothing to rank these by. Read them."]
        lines += [""]
        lines += [f"- {name}: {osv_id} {text or ''}" for name, osv_id, text in work.without_cve]
    if work.packages:
        assumed = [cve.ssvc_assumed for package in work.packages for cve in package.cves.values()]
        lines += [
            "",
            f"{sum(assumed)} of {len(assumed)} deadlines assume a missing SSVC value: the worst "
            "case for CVEs in KEV, the best case otherwise.",
            "Upgrades are the first fixed release in each advisory. Check for breaking changes.",
            "Deadlines are our reading of CISA BOD 26-04, not compliance advice.",
        ]
    return "\n".join([*lines, ""])


def _upgrades(work: Worklist, tiers: list[str]) -> list[str]:
    """The packages, then every CVE."""
    cves = [cve for package in work.packages for cve in package.cves.values()]
    overdue = sum(cve.due is not None and cve.due < work.as_of for cve in cves)
    lines = [
        f"As of {work.as_of} 00:00 UTC: {len(work.packages)} packages to upgrade for "
        f"{len(cves)} CVEs, {overdue} overdue.",
        "",
        "| # | Package | Now | Upgrade to | CVEs | No fix | First due | Top tier |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for number, package in enumerate(work.packages, start=1):
        lines.append(
            f"| {number} | {package.name} | {package.version} | {package.upgrade_to or 'none'} "
            f"| {len(package.cves)} | {package.without_fix} | {package.due or 'next upgrade'} "
            f"| {package.top_tier(tiers)} |"
        )
    lines += [
        "",
        "## CVEs",
        "",
        "| Package | CVE | Due | BOD 26-04 | Tier | Why | Fixed in |",
        "|---|---|---|---|---|---|---|",
    ]
    for package in work.packages:
        ordered = sorted(
            package.cves.items(),
            key=lambda row: (row[1].due or date.max, tiers.index(row[1].tier), row[0]),
        )
        for cve_id, cve in ordered:
            outcome = f"{cve.outcome}, assumed" if cve.ssvc_assumed else cve.outcome
            lines.append(
                f"| {package.name} | {cve_id} | {cve.due or 'next upgrade'} | {outcome} "
                f"| {cve.tier} | {cve.reason or ''} | {cve.upgrade_to or 'none'} |"
            )
    return lines
