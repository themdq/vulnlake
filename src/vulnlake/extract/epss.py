"""Daily EPSS files, one per score date."""

import gzip
import re
import zlib
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from pathlib import Path

from vulnlake.manifest import ManifestEntry, Status, current_entries
from vulnlake.raw_store import RawStore, new_run_id

SOURCE = "epss"
URL = "https://epss.empiricalsecurity.com/epss_scores-{day}.csv.gz"
FIRST_DAY = date(2021, 4, 14)
KNOWN_GAPS = frozenset(
    {
        date(2021, 4, 22),
        date(2021, 4, 23),
        date(2021, 4, 24),
        date(2021, 4, 25),
        date(2021, 4, 26),
        date(2021, 6, 7),
        date(2021, 6, 18),
        date(2022, 7, 14),
        date(2024, 12, 1),
    }
)
_DOWNLOADS = 4
_SCORE_DATE = re.compile(rb"^#.*score_date:([^,\s]+)")


@dataclass(frozen=True)
class EpssResult:
    entries: list[ManifestEntry]
    new_gaps: list[date]
    """Past days with no file that are not in KNOWN_GAPS."""


def extract(
    *,
    raw_root: Path,
    first: date,
    last: date,
    fetched_at: datetime,
    get: Callable[[str], bytes | None],
) -> EpssResult:
    """Save every day in the range that has no good file yet."""
    have = current_entries(raw_root, SOURCE)
    days = [first + timedelta(days=n) for n in range((last - first).days + 1)]
    wanted = [day for day in days if day.isoformat() not in have and day not in KNOWN_GAPS]

    store = RawStore(raw_root)
    run_id = new_run_id()
    entries: list[ManifestEntry] = []
    new_gaps: list[date] = []
    pool = ThreadPoolExecutor(_DOWNLOADS)
    try:
        downloads = pool.map(lambda day: get(URL.format(day=day)), wanted)
        for day, content in zip(wanted, downloads, strict=True):
            if content is None:
                if day < fetched_at.date():
                    new_gaps.append(day)
                continue
            entries.append(
                store.save(
                    source=SOURCE,
                    source_version=day.isoformat(),
                    source_date=day,
                    run_id=run_id,
                    filename=f"epss_scores-{day}.csv.gz",
                    content=content,
                    known_at=known_at(content, day),
                    fetched_at=fetched_at,
                    status=_status(content),
                )
            )
    finally:
        pool.shutdown(cancel_futures=True)
    return EpssResult(entries=entries, new_gaps=new_gaps)


def known_at(content: bytes, day: date) -> datetime:
    """The time in the file's header, or the end of the day if it does not give one.

    Files before 2022-02-04 have no header, and later ones used midnight to mean "this
    date". Taking midnight literally would claim the scores were public before they were.
    """
    try:
        header = gzip.decompress(content).split(b"\n", 1)[0]
    except OSError, EOFError, zlib.error:
        header = b""
    if match := _SCORE_DATE.match(header):
        stamp = datetime.fromisoformat(match[1].decode()).astimezone(UTC)
        if stamp.time() != time.min:
            return stamp
    return datetime.combine(day, time(23, 59, 59), tzinfo=UTC)


def _status(content: bytes) -> Status:
    try:
        gzip.decompress(content)
    except OSError, EOFError, zlib.error:
        return "quarantined"
    return "ok"
