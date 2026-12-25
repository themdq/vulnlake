"""The Parquet extract, and the dashboard that reads only that."""

import json
import re
from datetime import date
from pathlib import Path
from shutil import copytree

import duckdb
import pytest
from streamlit.testing.v1 import AppTest

from tests.integration.test_backtest import lake as backtest_lake  # noqa: F401
from vulnlake import backtest, cli, dbt, extract_parquet, worklist
from vulnlake.parse.inventory import purl

APP = Path("apps/dashboard/app.py").resolve()
LAST = date(2026, 7, 5)
TIERS = ["Exploited", "Likely", "Severe", "Backlog"]


@pytest.fixture(scope="module")
def extract(backtest_lake: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:  # noqa: F811
    """The hand-worked backtest, plus one CVE matched to four assets.

    `web` still has it, `worker` got rid of it, `new` was matched after the newest day began, and
    `gone` was taken out of config/assets.yml.
    """
    with duckdb.connect(str(backtest_lake)) as connection:
        connection.execute("set TimeZone = 'UTC'")
        connection.execute(
            f"""
            create table silver.component_vuln as select
                asset_id, '{purl("a", "1.0")}' as purl, 'a' as package, '1.0' as version,
                true as is_exposed, 'GHSA-1' as osv_id, 'CVE-1-2' as cve_id, 's' as summary,
                ['1.1'] as fixed_in, valid_from, valid_to
            from (values
                ('web', timestamptz '2026-07-01 00:00:00+00', null),
                ('worker', timestamptz '2026-07-01 00:00:00+00',
                    timestamptz '2026-07-03 12:00:00+00'),
                ('new', timestamptz '2026-07-05 06:00:00+00', null),
                ('gone', timestamptz '2026-07-01 00:00:00+00',
                    timestamptz '2026-07-03 12:00:00+00')
            ) as t(asset_id, valid_from, valid_to)
            """
        )
        connection.execute(
            """
            create table silver.asset_component as select
                asset_id, 'a' as package, timestamptz '2026-06-30 00:00:00+00' as valid_from,
                if(asset_id = 'gone', timestamptz '2026-07-03 12:00:00+00', null) as valid_to
            from (values ('web'), ('worker'), ('new'), ('gone')) as t(asset_id)
            """
        )
        connection.execute(
            """
            create table gold.asset_deadline as
            select as_of_date, asset_id, 'CVE-1-2' as cve_id, 'v1' as rule_version,
                'Likely' as tier, 'epss_at_least 0.1' as reason, false as kev_listed,
                '60D' as bod_outcome, false as ssvc_assumed, date '2026-07-01' as clock_start,
                due_date
            from (values ('web', date '2026-07-02', date '2026-08-30'),
                         ('web', date '2026-07-03', date '2026-07-05'),
                         ('web', date '2026-07-04', date '2026-07-05'),
                         ('web', date '2026-07-05', date '2026-07-05'),
                         ('worker', date '2026-07-02', date '2026-08-30'),
                         ('worker', date '2026-07-03', date '2026-07-05'),
                         ('gone', date '2026-07-02', date '2026-08-30'),
                         ('gone', date '2026-07-03', date '2026-07-05')
            ) as t(asset_id, as_of_date, due_date)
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
    assert (newest.as_of, newest.packages[0].due) == (LAST, date(2026, 7, 5))
    assert (past.as_of, past.packages[0].due) == (date(2026, 7, 2), date(2026, 8, 30))


def test_a_worklist_clears_when_nothing_is_left(extract: Path) -> None:
    with extract_parquet.connect(extract) as connection:
        work = worklist.read(connection, "worker", TIERS)
        before = worklist.read(connection, "worker", TIERS, as_of=date(2026, 7, 3))
    assert (work.as_of, work.packages) == (LAST, [])
    assert [package.name for package in before.packages] == ["a"]

    text = worklist.render(work, TIERS)
    assert "As of 2026-07-05 00:00 UTC: nothing to upgrade" in text
    assert "|" not in text, "no empty tables"
    assert "deadlines" not in text


def test_an_asset_without_packages_is_an_error_and_not_an_empty_worklist(
    extract: Path,
) -> None:
    with extract_parquet.connect(extract) as connection:
        with pytest.raises(LookupError, match="no packages in the inventory on 2026-07-05"):
            worklist.read(connection, "gone", TIERS)
        with pytest.raises(LookupError, match="no worklist for 'gone' on 2026-07-04"):
            worklist.read(connection, "gone", TIERS, as_of=date(2026, 7, 4))
        before = worklist.read(connection, "gone", TIERS, as_of=date(2026, 7, 3))
    assert [package.name for package in before.packages] == ["a"]


def test_an_advisory_without_a_cve_is_shown_even_if_nothing_else_is_left() -> None:
    work = worklist.Worklist("web", LAST, [], [("a", "GHSA-9", "text")])
    text = worklist.render(work, TIERS)
    assert "nothing to upgrade" in text
    assert "- a: GHSA-9 text" in text


@pytest.mark.parametrize(
    ("asset", "day"),
    [
        ("new", None),
        ("new", LAST),
        ("web", date(2026, 7, 1)),
        ("web", date(2026, 7, 6)),
    ],
)
def test_a_day_without_data_is_an_error_and_not_an_empty_worklist(
    extract: Path, asset: str, day: date | None
) -> None:
    with (
        extract_parquet.connect(extract) as connection,
        pytest.raises(LookupError, match=f"no worklist for '{asset}'.*first match"),
    ):
        worklist.read(connection, asset, TIERS, as_of=day)


def test_epss_days_from_before_the_backtest_are_a_clear_error(extract: Path) -> None:
    with extract_parquet.connect(extract) as connection:
        connection.execute(
            """
            create or replace view gold.backtest_workload as
            select 'signal' as rule_name, date '2026-06-01' as as_of_date where false
            """
        )
        with pytest.raises(LookupError, match=r"no worklist for 'web'.*vulnlake daily"):
            worklist.read(connection, "web", TIERS)


def test_summary_gives_each_rate_with_its_interval_and_workload(extract: Path) -> None:
    summary = json.loads((extract / "backtest_summary.json").read_text("utf-8"))
    (signal,) = [r for r in summary["periods"][0]["results"] if r["rule"] == "signal"]
    assert (signal["caught"], signal["missed"], signal["unpublished"]) == (4, 5, 1)
    assert signal["interval"][0] < signal["rate"] < signal["interval"][1]
    assert signal["flagged_per_day"] > 0
    assert summary["periods"][1]["results"] == []
    assert summary["days_without_epss"] == []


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


def test_dashboard_shows_when_nothing_is_left(app: AppTest) -> None:
    assert app.selectbox[0].options == ["web", "worker", "gone"], "no day for `new` yet"
    app.selectbox[0].set_value("worker").run()
    assert not app.exception
    assert app.selectbox[1].options == ["2026-07-05", "2026-07-04", "2026-07-03", "2026-07-02"]
    assert any("Nothing to upgrade" in text.value for text in app.info)
    assert not [t for t in app.dataframe if "Package" in t.value.columns]


def test_dashboard_says_that_an_asset_has_no_packages_now(app: AppTest) -> None:
    assert not app.warning
    app.selectbox[0].set_value("gone").run()
    assert not app.exception
    assert app.selectbox[1].options == ["2026-07-03", "2026-07-02"]
    (warning,) = app.warning
    assert "no packages in the inventory on 2026-07-05" in warning.value


@pytest.mark.parametrize(
    ("table", "text"),
    [
        ("gold.backtest_workload", "no day to show"),
        ("silver.component_vuln", "No matches yet"),
    ],
)
def test_dashboard_says_why_there_is_no_worklist(
    app: AppTest,
    extract: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    table: str,
    text: str,
) -> None:
    folder = copytree(extract, tmp_path / "empty")
    file = f"{table}.parquet"
    duckdb.connect().execute(f"copy (from '{extract / file}' limit 0) to '{folder / file}'")
    monkeypatch.setenv("VULNLAKE_EXTRACT", str(folder))
    app.run()
    assert not app.exception
    assert [text in info.value for info in app.info] == [True]


def test_an_extract_from_older_code_says_what_to_run(
    app: AppTest,
    extract: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    folder = copytree(extract, tmp_path / "extract")
    (folder / "silver.asset_component.parquet").unlink()
    message = r"no silver\.asset_component.*vulnlake build"

    with pytest.raises(SystemExit, match=message):
        cli.main(["--data-dir", str(tmp_path), "worklist", "web"])

    monkeypatch.setenv("VULNLAKE_EXTRACT", str(folder))
    app.run()
    assert not app.exception
    (error,) = app.error
    assert re.search(message, error.value)


def test_dashboard_never_shows_a_rate_without_interval_workload_and_caveat(app: AppTest) -> None:
    (table,) = [t.value for t in app.dataframe if "Caught" in t.value.columns]
    assert {"Rate", "95% interval", "Flagged per day"} <= set(table.columns)
    assert any("not first exploitation" in text.value for text in app.markdown)


def test_dashboard_warns_about_listings_judged_without_epss(
    app: AppTest, extract: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert not app.warning
    folder = copytree(extract, tmp_path / "gap")
    table = "gold.backtest_workload.parquet"
    duckdb.connect().execute(
        f"copy (from '{extract / table}' where as_of_date <> '2026-07-02') to '{folder / table}'"
    )
    monkeypatch.setenv("VULNLAKE_EXTRACT", str(folder))
    app.run()
    assert not app.exception
    (warning,) = app.warning
    assert "2026-07-02" in warning.value


def test_dashboard_does_not_offer_a_future_day(app: AppTest) -> None:
    assert app.date_input[0].max == app.date_input[0].value


def test_dashboard_looks_up_a_cve_on_a_past_date(app: AppTest) -> None:
    app.text_input[0].set_value("CVE-1-6")
    app.date_input[0].set_value(date(2026, 7, 2)).run()
    assert not app.exception
    facts = app.dataframe[-1].value.set_index("Fact")["Value"]
    assert facts["SSVC exploitation"] == "none", "it became active five hours later"
    assert facts["In KEV"] == "no"
