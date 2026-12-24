import gzip
import json
from datetime import UTC, datetime

import pytest

from vulnlake import source_check

NOW = datetime(2026, 12, 24, 15, tzinfo=UTC)
KEV_ITEM = {
    "cveID": "CVE-1-1",
    "vendorProject": "v",
    "product": "p",
    "vulnerabilityName": "n",
    "dateAdded": "2026-12-22",
    "shortDescription": "d",
    "requiredAction": "a",
    "dueDate": "2026-12-25",
}
EPSS = (
    "#model_version:v2026.06.15,score_date:2026-12-23T12:00:20Z\ncve,epss,percentile\nCVE-1-1,0,0"
)


def problems(kev: bytes | None = None, epss: str | None = EPSS) -> list[str]:
    kev = json.dumps({"vulnerabilities": [KEV_ITEM]}).encode() if kev is None else kev

    def get(url: str) -> bytes | None:
        if "epss_scores-2026-12-23" in url:
            return gzip.compress(epss.encode()) if epss else None
        assert "kev-data" in url
        return kev

    return source_check.check(get=get, now=NOW)


def test_unchanged_sources_have_no_problems() -> None:
    assert problems() == []


@pytest.mark.parametrize(
    ("kev", "expected"),
    [
        (json.dumps({"vulnerabilities": [KEV_ITEM | {"newField": 1}]}).encode(), "newField"),
        (json.dumps({"vulnerabilities": [KEV_ITEM | {"dueDate": None}]}).encode(), "dueDate"),
        (b"{", "kev"),
    ],
)
def test_changed_kev_schema_is_a_problem(kev: bytes, expected: str) -> None:
    (problem,) = problems(kev=kev)
    assert expected in problem


@pytest.mark.parametrize(
    ("epss", "expected"),
    [
        (EPSS.replace("percentile", "percentile,trend").replace(",0,0", ",0,0,up"), "trend"),
        (EPSS.replace("cve,epss", "cve_id,epss"), "epss"),
        (None, "no file"),
    ],
)
def test_changed_or_missing_epss_file_is_a_problem(epss: str | None, expected: str) -> None:
    (problem,) = problems(epss=epss)
    assert expected in problem
