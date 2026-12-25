from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from vulnlake.backtest import Result, inputs, render, wilson_interval
from vulnlake.raw_store import RawStore


def test_wilson_interval_matches_a_published_example() -> None:
    # Newcombe (1998), Statistics in Medicine 17, table I: 81 of 263, method 3.
    low, high = wilson_interval(81, 263)
    assert (round(low, 4), round(high, 4)) == (0.2553, 0.3662)


def test_wilson_interval_without_observations_is_everything() -> None:
    assert wilson_interval(0, 0) == (0.0, 1.0)


def test_a_rate_needs_a_judged_listing() -> None:
    result = Result("signal", caught=1, missed=3, unpublished=7, flagged=5, population=100)
    assert (result.judged, result.rate) == (4, 0.25)
    assert result.interval == wilson_interval(1, 4)

    nothing = Result("signal", caught=0, missed=0, unpublished=7, flagged=5, population=100)
    assert (nothing.judged, nothing.rate, nothing.interval) == (0, None, (0.0, 1.0))


@pytest.fixture
def text() -> str:
    result = Result(
        rule="signal", caught=38, missed=151, unpublished=53, flagged=18_930, population=378_600
    )
    return render(
        "v1",
        {"Exploratory": [result], "Final": []},
        first=date(2026, 6, 16),
        last=date(2026, 12, 23),
    )


def test_report_gives_rate_interval_and_workload_together(text: str) -> None:
    assert "| signal | 38 of 189 | 20.1% | 15.0% to 26.4% | 18,930 | 5.0% | 4.0x |" in text


def test_report_states_its_limits(text: str) -> None:
    assert "53 more were not published" in text
    assert "not first exploitation" in text
    assert "No listings yet" in text


def test_inputs_pin_the_last_commit_and_every_score_file_used(tmp_path: Path) -> None:
    def save(source: str, day: date, version: str) -> None:
        when = datetime(day.year, day.month, day.day, 12, tzinfo=UTC)
        RawStore(tmp_path).save(
            source=source,
            source_version=version,
            source_date=day,
            run_id="r",
            filename=version,
            content=version.encode(),
            known_at=when,
            fetched_at=when,
        )

    for source in ("kev", "cve"):
        save(source, date(2026, 6, 16), f"{source}-old")
        save(source, date(2026, 6, 17), f"{source}-new")
        save(source, date(2026, 6, 18), f"{source}-after-the-last-day")
    for n in (14, 15, 16, 17):
        save("epss", date(2026, 6, n), f"2026-06-{n}")

    lines = inputs(tmp_path, first=date(2026, 6, 16), last=date(2026, 6, 17))

    assert lines[1:3] == ["kev,2026-06-17,kev-new", "cve,2026-06-17,cve-new"]
    assert [line.split(",")[1] for line in lines[3:-1]] == ["2026-06-15", "2026-06-16"]
