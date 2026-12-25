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


def read(
    connection: duckdb.DuckDBPyConnection,
    asset_id: str,
    tiers: list[str],
    as_of: date | None = None,
) -> Worklist:
    """One day, or the newest there is. `tiers` go from most to least urgent.

    The connection must use UTC.
    """
    if as_of is None:
        ((as_of,),) = connection.execute(
            "select max(as_of_date) from gold.asset_deadline where asset_id = ?", [asset_id]
        ).fetchall()
    if as_of is None:
        raise LookupError(
            f"no deadlines for {asset_id!r}. It needs an OSV match and a later EPSS file: "
            "run `vulnlake daily`"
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
    cves = [cve for package in work.packages for cve in package.cves.values()]
    overdue = sum(cve.due is not None and cve.due < work.as_of for cve in cves)
    assumed = sum(cve.ssvc_assumed for cve in cves)
    lines = [
        f"# Worklist for {work.asset_id}",
        "",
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
    if work.without_cve:
        lines += ["", "## Advisories without a CVE", "", "Nothing to rank these by. Read them."]
        lines += [""]
        lines += [f"- {name}: {osv_id} {text or ''}" for name, osv_id, text in work.without_cve]
    lines += [
        "",
        f"{assumed} of {len(cves)} deadlines assume a missing SSVC value: the worst case for CVEs "
        "in KEV, the best case otherwise.",
        "Upgrades are the first fixed release in each advisory. Check for breaking changes.",
        "Deadlines are our reading of CISA BOD 26-04, not compliance advice.",
        "",
    ]
    return "\n".join(lines)
