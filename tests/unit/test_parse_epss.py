import gzip
from datetime import UTC, date, datetime

import pytest

from vulnlake.manifest import ManifestEntry
from vulnlake.parse import epss

HEADER = "#model_version:v2026.06.15,score_date:2026-06-16T12:03:06Z"
ENTRY = ManifestEntry(
    run_id="run-1",
    source="epss",
    source_version="2026-06-16",
    source_date=date(2026, 6, 16),
    known_at=datetime(2026, 6, 16, 12, 3, 6, tzinfo=UTC),
    fetched_at=datetime(2026, 6, 17, tzinfo=UTC),
    sha256="",
    path="",
    status="ok",
)


def file(*lines: str) -> bytes:
    return gzip.compress("\n".join([*lines, ""]).encode())


def test_scores_become_typed_rows_with_version_and_lineage() -> None:
    table = epss.parse(file(HEADER, "cve,epss,percentile", "CVE-2023-1,4.3e-4,0.25"), ENTRY)

    assert table.to_pylist() == [
        {
            "score_date": date(2026, 6, 16),
            "cve_id": "CVE-2023-1",
            "epss": 0.00043,
            "percentile": 0.25,
            "model_version": "v2026.06.15",
            "known_at": ENTRY.known_at,
            "run_id": "run-1",
        }
    ]


def test_oldest_files_have_no_header_or_percentile_and_are_model_v1() -> None:
    (row,) = epss.parse(file("cve,epss", "CVE-2020-5902,0.65117"), ENTRY).to_pylist()

    assert (row["model_version"], row["percentile"], row["epss"]) == ("v1", None, 0.65117)


@pytest.mark.parametrize("score", ["1.2,0.5", "-0.1,0.5", "0.5,1.5", ",0.5"])
def test_score_outside_zero_to_one_or_missing_fails(score: str) -> None:
    with pytest.raises(ValueError, match="between 0 and 1"):
        epss.parse(file(HEADER, "cve,epss,percentile", f"CVE-1-1,{score}"), ENTRY)


def test_duplicate_cve_fails() -> None:
    with pytest.raises(ValueError, match="duplicate"):
        epss.parse(file(HEADER, "cve,epss,percentile", "CVE-1-1,0,0", "CVE-1-1,0,0"), ENTRY)


def test_file_for_another_day_fails() -> None:
    other = HEADER.replace("06-16T", "06-17T")

    with pytest.raises(ValueError, match="2026-06-17"):
        epss.parse(file(other, "cve,epss,percentile", "CVE-1-1,0,0"), ENTRY)


def test_empty_file_fails() -> None:
    with pytest.raises(ValueError, match="no scores"):
        epss.parse(file(HEADER, "cve,epss,percentile"), ENTRY)


def test_new_column_is_warned_about(caplog: pytest.LogCaptureFixture) -> None:
    epss.parse(file(HEADER, "cve,epss,percentile,trend", "CVE-1-1,0,0,up"), ENTRY)

    assert caplog.messages == ["epss 2026-06-16: unknown columns ignored: trend"]
