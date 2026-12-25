import gzip
import time
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest

from vulnlake.extract import epss
from vulnlake.manifest import current_entries, read_entries

NOW = datetime(2026, 6, 20, 12, tzinfo=UTC)


def scores(day: date) -> bytes:
    header = f"#model_version:v2026.06.15,score_date:{day}T12:03:06Z"
    return gzip.compress(f"{header}\ncve,epss,percentile\nCVE-1-1,0.5,0.9\n".encode())


def stamped(stamp: str) -> bytes:
    header = f"#model_version:v2026.06.15,score_date:{stamp}"
    return gzip.compress(f"{header}\ncve,epss\nCVE-1-1,0.5\n".encode())


@pytest.fixture
def moscow_time(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """A machine whose local zone is not UTC."""
    with monkeypatch.context() as patch:
        patch.setenv("TZ", "Europe/Moscow")
        time.tzset()
        yield
    time.tzset()


class FakeSite:
    def __init__(self, *missing: date) -> None:
        self.missing = missing
        self.requested: list[date] = []

    def get(self, url: str) -> bytes | None:
        day = date.fromisoformat(url.removesuffix(".csv.gz")[-10:])
        self.requested.append(day)
        return None if day in self.missing else scores(day)


def run(tmp_path: Path, site: FakeSite, first: date, last: date) -> epss.EpssResult:
    return epss.extract(raw_root=tmp_path, first=first, last=last, fetched_at=NOW, get=site.get)


def test_each_day_is_saved_with_the_time_in_its_header(tmp_path: Path) -> None:
    result = run(tmp_path, FakeSite(), date(2026, 6, 15), date(2026, 6, 16))

    assert [entry.source_version for entry in result.entries] == ["2026-06-15", "2026-06-16"]
    entry = result.entries[1]
    assert entry.known_at == datetime(2026, 6, 16, 12, 3, 6, tzinfo=UTC)
    assert entry.path.endswith("/epss_scores-2026-06-16.csv.gz")
    assert (tmp_path / entry.path).read_bytes() == scores(date(2026, 6, 16))


def test_days_already_saved_are_not_requested_again(tmp_path: Path) -> None:
    run(tmp_path, FakeSite(), date(2026, 6, 15), date(2026, 6, 16))
    site = FakeSite()

    run(tmp_path, site, date(2026, 6, 15), date(2026, 6, 17))

    assert site.requested == [date(2026, 6, 17)]


def test_known_gap_is_neither_requested_nor_reported(tmp_path: Path) -> None:
    site = FakeSite()

    result = run(tmp_path, site, date(2024, 12, 1), date(2024, 12, 1))

    assert (site.requested, result.new_gaps) == ([], [])


def test_new_gap_is_reported_and_tried_again_next_time(tmp_path: Path) -> None:
    gap = date(2026, 6, 16)
    result = run(tmp_path, FakeSite(gap), date(2026, 6, 15), date(2026, 6, 17))
    assert result.new_gaps == [gap]
    assert len(result.entries) == 2

    later = run(tmp_path, FakeSite(), date(2026, 6, 15), date(2026, 6, 17))
    assert [entry.source_version for entry in later.entries] == ["2026-06-16"]


def test_todays_file_not_published_yet_is_not_a_gap(tmp_path: Path) -> None:
    today = NOW.date()

    assert run(tmp_path, FakeSite(today), today, today).new_gaps == []


def test_corrupt_download_is_quarantined_and_fetched_again(tmp_path: Path) -> None:
    day = date(2026, 6, 15)
    epss.extract(
        raw_root=tmp_path, first=day, last=day, fetched_at=NOW, get=lambda _: scores(day)[:-9]
    )
    assert [entry.status for entry in read_entries(tmp_path, "epss")] == ["quarantined"]

    run(tmp_path, FakeSite(), day, day)
    assert list(current_entries(tmp_path, "epss")) == ["2026-06-15"]


def test_file_of_another_day_is_quarantined_and_fetched_again(tmp_path: Path) -> None:
    day = date(2026, 6, 15)
    stale = scores(day - timedelta(days=1))
    epss.extract(raw_root=tmp_path, first=day, last=day, fetched_at=NOW, get=lambda _: stale)
    assert [entry.status for entry in read_entries(tmp_path, "epss")] == ["quarantined"]

    run(tmp_path, FakeSite(), day, day)
    assert list(current_entries(tmp_path, "epss")) == ["2026-06-15"]


@pytest.mark.parametrize(
    ("stamp", "known"),
    [
        ("2026-06-15", "2026-06-15T23:59:59+00:00"),
        ("2026-06-15T00:00:00", "2026-06-15T23:59:59+00:00"),
        ("2026-06-15T12:03:06", "2026-06-15T12:03:06+00:00"),
        ("2026-06-15T01:00:00+03:00", "2026-06-14T22:00:00+00:00"),
    ],
)
@pytest.mark.usefixtures("moscow_time")
def test_the_day_is_the_one_written_in_the_header(tmp_path: Path, stamp: str, known: str) -> None:
    day = date(2026, 6, 15)

    result = epss.extract(
        raw_root=tmp_path, first=day, last=day, fetched_at=NOW, get=lambda _: stamped(stamp)
    )

    (entry,) = result.entries
    assert (entry.status, entry.known_at) == ("ok", datetime.fromisoformat(known))


@pytest.mark.parametrize("stamp", ["2026-13-45", "junk"])
def test_unreadable_date_is_quarantined_and_later_days_are_saved(
    tmp_path: Path, stamp: str
) -> None:
    first, last = date(2026, 6, 15), date(2026, 6, 16)

    def get(url: str) -> bytes:
        return stamped(stamp) if str(first) in url else scores(last)

    result = epss.extract(raw_root=tmp_path, first=first, last=last, fetched_at=NOW, get=get)

    assert [entry.status for entry in result.entries] == ["quarantined", "ok"]
    assert result.entries[0].known_at == datetime(2026, 6, 15, 23, 59, 59, tzinfo=UTC)


@pytest.mark.parametrize("header", ["#model_version:v1", "#score_date:2026-06-15", "#"])
def test_a_header_that_the_parser_refuses_is_quarantined(tmp_path: Path, header: str) -> None:
    day = date(2026, 6, 15)
    content = gzip.compress(f"{header}\ncve,epss\nCVE-1-1,0.5\n".encode())

    result = epss.extract(
        raw_root=tmp_path, first=day, last=day, fetched_at=NOW, get=lambda _: content
    )

    assert [entry.status for entry in result.entries] == ["quarantined"]


def test_a_past_day_with_only_a_quarantined_file_is_a_gap(tmp_path: Path) -> None:
    today = NOW.date()
    yesterday = today - timedelta(days=1)

    for _ in range(2):  # and it stays one
        result = epss.extract(
            raw_root=tmp_path, first=yesterday, last=today, fetched_at=NOW, get=lambda _: b"junk"
        )
        assert [entry.status for entry in result.entries] == ["quarantined"] * 2
        assert result.new_gaps == [yesterday], "today's file may still be replaced"


def test_file_without_a_header_is_ok(tmp_path: Path) -> None:
    day = date(2021, 5, 1)
    content = gzip.compress(b"cve,epss\nCVE-1-1,0.5\n")

    result = epss.extract(
        raw_root=tmp_path, first=day, last=day, fetched_at=NOW, get=lambda _: content
    )

    assert [entry.status for entry in result.entries] == ["ok"]


def test_failure_part_way_keeps_the_days_already_saved(tmp_path: Path) -> None:
    def get(url: str) -> bytes:
        if "2026-06-17" in url:
            raise OSError("connection reset")
        return scores(date.fromisoformat(url.removesuffix(".csv.gz")[-10:]))

    with pytest.raises(OSError, match="reset"):
        epss.extract(
            raw_root=tmp_path,
            first=date(2026, 6, 15),
            last=date(2026, 6, 17),
            fetched_at=NOW,
            get=get,
        )

    assert list(current_entries(tmp_path, "epss")) == ["2026-06-15", "2026-06-16"]


@pytest.mark.parametrize(
    "header",
    [
        "cve,epss",  # before 2022-02-04 there was no header line
        "#model_version:v2023.03.01,score_date:2023-03-07T00:00:00+0000",  # a date, not a time
    ],
)
def test_file_without_a_real_time_counts_as_known_at_the_end_of_its_day(header: str) -> None:
    day = date(2023, 3, 7)
    content = gzip.compress(f"{header}\n".encode())

    end_of_day = datetime(2023, 3, 8, tzinfo=UTC) - timedelta(seconds=1)
    assert epss.known_at(content, day) == end_of_day
