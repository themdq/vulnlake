"""The Parquet extract, and the dashboard that reads only that."""

import json
from datetime import date
from pathlib import Path

import duckdb
import pytest
from streamlit.testing.v1 import AppTest

from tests.integration.test_backtest import lake as backtest_lake  # noqa: F401
from vulnlake import backtest, dbt, extract_parquet, worklist
from vulnlake.parse.inventory import purl

APP = Path("apps/dashboard/app.py").resolve()
LAST = date(2026, 7, 5)
TIERS = ["Exploited", "Likely", "Severe", "Backlog"]


@pytest.fixture(scope="module")
def extract(backtest_lake: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:  # noqa: F811
    """The hand-worked backtest, plus one matched CVE."""
    with duckdb.connect(str(backtest_lake)) as connection:
        connection.execute("set TimeZone = 'UTC'")
        connection.execute(
            f"""
            create table silver.component_vuln as select
                'web' as asset_id, '{purl("a", "1.0")}' as purl, 'a' as package, '1.0' as version,
                true as is_exposed, 'GHSA-1' as osv_id, 'CVE-1-2' as cve_id, 's' as summary,
                ['1.1'] as fixed_in, timestamptz '2026-07-01 00:00:00+00' as valid_from,
                cast(null as timestamptz) as valid_to
            """
        )
        connection.execute(
            """
            create table gold.asset_deadline as
            select as_of_date, 'web' as asset_id, 'CVE-1-2' as cve_id, 'v1' as rule_version,
                'Likely' as tier, 'epss_at_least 0.1' as reason, false as kev_listed,
                '60D' as bod_outcome, false as ssvc_assumed, date '2026-07-01' as clock_start,
                due_date
            from (values (date '2026-07-02', date '2026-08-30'),
                         (date '2026-07-03', date '2026-07-05')) as t(as_of_date, due_date)
            """
        )
        connection.execute("create table gold.cve_signal as select 'CVE-1-2' as cve_id")
    folder = tmp_path_factory.mktemp("extract")
    extract_parquet.write(backtest_lake, folder, dbt.load_rules(), LAST)
    return folder


def test_extract_gives_the_same_answers_as_the_lake(
    extract: Path,
    backtest_lake: Path,  # noqa: F811
) -> None:
    with extract_parquet.connect(extract) as small, duckdb.connect(str(backtest_lake)) as full:
        small_results, full_results = (
            backtest.read_results(connection, date(2026, 6, 16), LAST, known_through=LAST)
            for connection in (small, full)
        )
        assert small_results == full_results
        assert small.execute("select count(*) from silver.cve_history").fetchall() == (
            full.execute("select count(*) from silver.cve_history").fetchall()
        )


def test_a_worklist_can_be_read_for_a_past_day(extract: Path) -> None:
    with extract_parquet.connect(extract) as connection:
        newest = worklist.read(connection, "web", TIERS)
        past = worklist.read(connection, "web", TIERS, as_of=date(2026, 7, 2))
    assert (newest.as_of, newest.packages[0].due) == (date(2026, 7, 3), date(2026, 7, 5))
    assert (past.as_of, past.packages[0].due) == (date(2026, 7, 2), date(2026, 8, 30))


def test_summary_gives_each_rate_with_its_interval_and_workload(extract: Path) -> None:
    summary = json.loads((extract / "backtest_summary.json").read_text("utf-8"))
    (signal,) = [r for r in summary["periods"][0]["results"] if r["rule"] == "signal"]
    assert (signal["caught"], signal["missed"], signal["unpublished"]) == (4, 5, 1)
    assert signal["interval"][0] < signal["rate"] < signal["interval"][1]
    assert signal["flagged_per_day"] > 0
    assert summary["periods"][1]["results"] == []


def test_writing_again_replaces_the_extract(extract: Path, backtest_lake: Path) -> None:  # noqa: F811
    before = sorted(path.name for path in extract.iterdir())
    extract_parquet.write(backtest_lake, extract, dbt.load_rules(), LAST)
    assert sorted(path.name for path in extract.iterdir()) == before


@pytest.fixture
def app(extract: Path, monkeypatch: pytest.MonkeyPatch) -> AppTest:
    monkeypatch.setenv("VULNLAKE_EXTRACT", str(extract))
    app = AppTest.from_file(str(APP), default_timeout=30).run()
    assert not app.exception
    return app


def test_dashboard_shows_the_worklist(app: AppTest) -> None:
    assert app.dataframe[0].value["Package"].tolist() == ["a"]
    assert app.dataframe[0].value["Upgrade to"].tolist() == ["1.1"]


def test_dashboard_never_shows_a_rate_without_interval_workload_and_caveat(app: AppTest) -> None:
    (table,) = [t.value for t in app.dataframe if "Caught" in t.value.columns]
    assert {"Rate", "95% interval", "Flagged per day"} <= set(table.columns)
    assert any("not first exploitation" in text.value for text in app.markdown)


def test_dashboard_does_not_offer_a_future_day(app: AppTest) -> None:
    assert app.date_input[0].max == app.date_input[0].value


def test_dashboard_looks_up_a_cve_on_a_past_date(app: AppTest) -> None:
    app.text_input[0].set_value("CVE-1-6")
    app.date_input[0].set_value(date(2026, 7, 2)).run()
    assert not app.exception
    facts = app.dataframe[-1].value.set_index("Fact")["Value"]
    assert facts["SSVC exploitation"] == "none", "it became active five hours later"
    assert facts["In KEV"] == "no"
