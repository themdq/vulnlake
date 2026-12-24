"""Has a source changed shape? Fetches one live file from each and parses it."""

import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta

from vulnlake.extract import epss as epss_source
from vulnlake.extract import kev as kev_source
from vulnlake.manifest import ManifestEntry
from vulnlake.parse import epss, kev

KEV_LATEST = f"https://raw.githubusercontent.com/cisagov/kev-data/HEAD/{kev_source.FILENAME}"


def check(*, get: Callable[[str], bytes | None], now: datetime) -> list[str]:
    """Every problem found. Anything a parser would only warn about counts."""
    yesterday = now.date() - timedelta(days=1)  # today's EPSS file may not be out yet
    sources = (
        ("kev", KEV_LATEST, "latest", kev.parse),
        ("epss", epss_source.URL.format(day=yesterday), str(yesterday), epss.parse),
    )
    problems: list[str] = []
    for source, url, source_version, parse in sources:
        content = get(url)
        if content is None:
            problems.append(f"{source}: no file at {url}")
            continue
        entry = ManifestEntry(
            run_id="check",
            source=source,
            source_version=source_version,
            source_date=yesterday,
            known_at=now,
            fetched_at=now,
            sha256="",
            path="",
            status="ok",
        )
        with _parser_warnings() as warnings:
            try:
                parse(content, entry)
            except (ValueError, TypeError, AttributeError, OSError) as error:
                warnings.append(f"{source}: {error}")
        problems += warnings
    return problems


class _Collector(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


@contextmanager
def _parser_warnings() -> Iterator[list[str]]:
    collector = _Collector()
    logger = logging.getLogger("vulnlake.parse")
    logger.addHandler(collector)
    try:
        yield collector.messages
    finally:
        logger.removeHandler(collector)
