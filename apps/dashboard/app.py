"""Read-only dashboard over the Parquet extract. Run: uv run streamlit run apps/dashboard/app.py"""

import os
import re
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import altair as alt
import duckdb
import pandas as pd
import streamlit as st

from vulnlake import backtest, dbt, extract_parquet, worklist

EXTRACT = Path(os.environ.get("VULNLAKE_EXTRACT", "data/extract"))
RULE_NAMES = {
    "signal": "Combined signal (ours)",
    "cvss_critical": "CVSS 9.0 or higher",
    "epss_only": "EPSS 0.10 or higher",
    "ssvc_only": "SSVC only",
}


def show_worklist(connection: duckdb.DuckDBPyConnection, tiers: list[str]) -> None:
    known = worklist.days(connection)
    days = {asset: found for asset, found in known.items() if found}
    if not days:
        reason = "There are matches, but no day to show for them yet" if known else "No matches yet"
        st.info(f"{reason}. Run `uv run vulnlake daily`.")
        return
    newest = worklist.newest_day(connection)
    left, right = st.columns(2)
    asset = left.selectbox("Asset", sorted(days, key=lambda name: days[name][0] != newest))
    day = right.selectbox("As of 00:00 UTC on", days[asset])
    if days[asset][0] != newest:
        st.warning(f"{asset} has no packages in the inventory on {newest}. This is an older list.")
    work = worklist.read(connection, asset, tiers, as_of=day)

    cves = [cve for package in work.packages for cve in package.cves.values()]
    counts = st.columns(3)
    counts[0].metric("Packages to upgrade", len(work.packages))
    counts[1].metric("CVEs they fix", sum(cve.upgrade_to is not None for cve in cves))
    counts[2].metric("Overdue CVEs", sum(bool(cve.due and cve.due < work.as_of) for cve in cves))

    upgrades = []
    details = []
    for package in work.packages:
        upgrades.append(
            {
                "Package": package.name,
                "Now": package.version,
                "Upgrade to": str(package.upgrade_to or "no fix yet"),
                "First due": package.due,
                "CVEs": len(package.cves),
                "Without a fix": package.without_fix,
                "Top tier": package.top_tier(tiers),
            }
        )
        details += [
            {
                "Package": package.name,
                "CVE": cve_id,
                "Due": cve.due,
                "BOD 26-04": cve.outcome,
                "SSVC assumed": cve.ssvc_assumed,
                "Tier": cve.tier,
                "Why": cve.reason,
            }
            for cve_id, cve in package.cves.items()
        ]
    if work.packages:
        st.dataframe(pd.DataFrame(upgrades), hide_index=True)
        with st.expander("Every CVE"):
            st.dataframe(pd.DataFrame(details), hide_index=True)
    else:
        st.info("Nothing to upgrade for a known CVE.")
    if work.without_cve:
        with st.expander(f"{len(work.without_cve)} advisories without a CVE"):
            st.dataframe(
                pd.DataFrame(work.without_cve, columns=["Package", "Advisory", "Summary"]),
                hide_index=True,
            )
    st.caption(
        "Superset is an example inventory, not a system anyone here runs. Deadlines are our "
        "reading of CISA BOD 26-04, not compliance advice. No due date means the next upgrade."
    )


def show_backtest(connection: duckdb.DuckDBPyConnection, today: date) -> None:
    st.markdown(
        "How many CVEs that CISA added to KEV were already flagged the day before? "
        "**KEV listing is not first exploitation**, so this measures agreement with CISA's list, "
        "not detection of attacks."
    )
    yesterday = today - timedelta(days=1)
    rules = dbt.load_rules()
    if gaps := backtest.days_without_epss(connection, rules, yesterday):
        st.warning(
            f"There is no EPSS file for the day before {', '.join(map(str, gaps))}. Listings on "
            "those days are judged without EPSS scores, so the rates below can be too low."
        )
    for name, first, last in backtest.periods_of(rules, yesterday):
        st.subheader(name)
        results = backtest.read_results(connection, first, last, known_through=yesterday)
        if not results:
            st.write("No listings yet.")
            continue
        rows = []
        for result in results:
            low, high = result.interval
            rows.append(
                {
                    "Rule": RULE_NAMES.get(result.rule, result.rule),
                    "Caught": f"{result.caught} of {result.judged}",
                    "Rate": "n/a" if result.rate is None else f"{result.rate:.1%}",
                    "95% interval": f"{low:.0%} to {high:.0%}",
                    "Flagged per day": result.flagged,
                    "rate": result.rate,
                    "low": low,
                    "high": high,
                }
            )
        frame = pd.DataFrame(rows)
        st.altair_chart(interval_chart(frame))
        st.dataframe(
            frame.drop(columns=["rate", "low", "high"]),
            hide_index=True,
            column_config={"Flagged per day": st.column_config.NumberColumn(format="localized")},
        )
        st.caption(
            f"{results[0].unpublished} more were not published before the listing, so no rule "
            "could flag them. They are not in the rate."
        )


def interval_chart(frame: pd.DataFrame) -> alt.LayerChart:
    """Dots with 95% intervals. One colour, because the axis already names each rule."""
    dark = st.context.theme.type == "dark"
    color = "#338ced" if dark else "#257de0"
    ink = "#efefef" if dark else "#191919"
    base = alt.Chart(frame).encode(
        y=alt.Y("Rule:N", sort=None, title=None, axis=alt.Axis(labelLimit=220, ticks=False)),
        tooltip=["Rule", "Caught", "95% interval", alt.Tooltip("Flagged per day:Q", format=",")],
    )
    share = alt.Scale(domain=[0, 1])
    line = base.mark_rule(strokeWidth=2, color=color).encode(
        x=alt.X(
            "low:Q",
            scale=share,
            title="Share of KEV additions flagged the day before",
            axis=alt.Axis(format="%", tickCount=5),
        ),
        x2="high:Q",
    )
    dot = base.mark_point(size=110, filled=True, opacity=1, color=color).encode(x="rate:Q")
    label = base.mark_text(dy=-13, color=ink).encode(
        x="rate:Q", text=alt.Text("rate:Q", format=".0%")
    )
    chart: alt.LayerChart = (line + dot + label).properties(height=52 * len(frame) + 40)
    return chart


def show_past(connection: duckdb.DuckDBPyConnection, today: date) -> None:
    left, right = st.columns(2)
    cve_id = left.text_input("CVE", "CVE-2023-20867").strip().upper()
    day = right.date_input("Before 00:00 UTC on", today, max_value=today)
    if not re.fullmatch(r"CVE-\d+-\d+", cve_id) or not isinstance(day, date):
        st.warning("Enter a CVE ID such as CVE-2023-20867, and a date.")
        return
    facts: dict[str, object] = {}
    for table, columns in (
        (
            "cve_history",
            {
                "state": "CVE record",
                "cvss_score": "CVSS score",
                "ssvc_exploitation": "SSVC exploitation",
                "ssvc_automatable": "SSVC automatable",
                "ssvc_technical_impact": "SSVC technical impact",
            },
        ),
        (
            "kev_history",
            {
                "is_listed": "In KEV",
                "date_added": "KEV date added",
                "ransomware_use": "KEV ransomware use",
            },
        ),
    ):
        rows = connection.execute(
            f"select {', '.join(columns)} from silver.{table} where cve_id = $cve "
            "and valid_from < $day and (valid_to is null or valid_to >= $day)",
            {"cve": cve_id, "day": day},
        ).fetchall()
        values = rows[0] if rows else [None] * len(columns)
        facts |= dict(zip(columns.values(), values, strict=True))
    facts["In KEV"] = "yes" if facts["In KEV"] else "no"
    shown = [(name, "not known" if value is None else str(value)) for name, value in facts.items()]
    st.dataframe(pd.DataFrame(shown, columns=["Fact", "Value"]), hide_index=True)
    st.caption(
        "CVE records go back to 2026-06-14. For the EPSS score too, use `uv run vulnlake as-of`."
    )


def main() -> None:
    st.set_page_config(page_title="Exploit-Risk Lakehouse", layout="wide")
    st.title("Exploit-Risk Lakehouse")
    if not EXTRACT.is_dir():
        st.error(f"There is no extract in {EXTRACT}. Run `uv run vulnlake daily` first.")
        return
    try:
        extract = extract_parquet.connect(EXTRACT)
    except extract_parquet.MissingTableError as error:
        st.error(str(error))
        return
    tiers = [tier["name"] for tier in dbt.load_rules()["tiers"]]
    with extract as connection:
        today = datetime.now(UTC).date()
        work, test, past = st.tabs(["What to fix", "Backtest", "What was known"])
        with work:
            show_worklist(connection, tiers)
        with test:
            show_backtest(connection, today)
        with past:
            show_past(connection, today)
    st.caption(
        "Data: KEV and SSVC from CISA, CVE records from the CVE Program, EPSS from FIRST and "
        "Empirical Security, advisories from OSV.dev, deadlines table from CERT/CC."
    )


main()
