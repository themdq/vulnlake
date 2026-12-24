import json
from compression import zstd
from datetime import UTC, date, datetime
from typing import Any

import pytest

from vulnlake.manifest import ManifestEntry
from vulnlake.parse import cve

COMMITTED = datetime(2026, 6, 15, 16, tzinfo=UTC)
ENTRY = ManifestEntry(
    run_id="run-1",
    source="cve",
    source_version="last-commit",
    source_date=date(2026, 6, 15),
    known_at=datetime(2026, 6, 15, 23, tzinfo=UTC),
    fetched_at=datetime(2026, 6, 16, tzinfo=UTC),
    sha256="",
    path="",
    status="ok",
)
SSVC = {
    "other": {
        "type": "ssvc",
        "content": {
            "timestamp": "2026-06-15T15:12:03.483451Z",
            "options": [
                {"Exploitation": "poc"},
                {"Automatable": "yes"},
                {"Technical Impact": "partial"},
            ],
        },
    }
}


def record(cna: list[Any] | None = None, adp: list[Any] | None = None, **meta: str) -> str:
    containers: dict[str, Any] = {"cna": {"metrics": cna or []}}
    if adp is not None:
        containers["adp"] = [{"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": adp}]
    metadata = {
        "cveId": "CVE-2026-1",
        "state": "PUBLISHED",
        "datePublished": "2026-06-15T10:00:00.000Z",
    } | meta
    return json.dumps({"cveMetadata": metadata, "containers": containers})


def parse(text: str) -> dict[str, Any]:
    line = {
        "commit": "abc",
        "committed_at": COMMITTED.isoformat(),
        "path": "cves/2026/0xxx/CVE-2026-1.json",
        "blob": "b10b",
        "record": text,
    }
    (row,) = cve.parse(zstd.compress(json.dumps(line).encode()), ENTRY).to_pylist()
    return dict(row)


def cvss(version: str, score: float) -> dict[str, Any]:
    return {f"cvssV{version.replace('.', '_')}": {"version": version, "baseScore": score}}


def test_record_becomes_a_row_known_at_its_own_commit_time() -> None:
    assert parse(record(cna=[cvss("3.1", 9.8)], adp=[SSVC])) == {
        "cve_id": "CVE-2026-1",
        "known_at": COMMITTED,
        "commit_sha": "abc",
        "state": "PUBLISHED",
        "date_published": datetime(2026, 6, 15, 10, tzinfo=UTC),
        "cvss_version": "3.1",
        "cvss_score": 9.8,
        "ssvc_exploitation": "poc",
        "ssvc_automatable": "yes",
        "ssvc_technical_impact": "partial",
        "ssvc_timestamp": datetime(2026, 6, 15, 15, 12, 3, 483451, tzinfo=UTC),
        "record_blob": "b10b",
        "source_version": "last-commit",
        "run_id": "run-1",
    }


def test_missing_ssvc_is_null_not_none_the_word() -> None:
    row = parse(record())
    assert (row["ssvc_exploitation"], row["ssvc_automatable"], row["cvss_score"]) == (None,) * 3


@pytest.mark.parametrize(
    ("cna", "adp", "expected"),
    [
        ([cvss("3.1", 9.8), cvss("4.0", 8.7)], [], ("4.0", 8.7)),  # newest version wins
        ([cvss("3.1", 5.0), cvss("3.1", 7.0)], [], ("3.1", 7.0)),  # then the higher score
        ([cvss("2.0", 5.0)], [cvss("3.1", 9.0)], ("2.0", 5.0)),  # the CNA before CISA
        ([], [cvss("3.1", 9.0)], ("3.1", 9.0)),
    ],
)
def test_one_cvss_score_is_chosen(
    cna: list[Any], adp: list[Any], expected: tuple[str, float]
) -> None:
    row = parse(record(cna=cna, adp=adp))
    assert (row["cvss_version"], row["cvss_score"]) == expected


def test_rejected_record_without_dates_or_metrics_is_kept() -> None:
    text = json.dumps(
        {"cveMetadata": {"cveId": "CVE-2026-1", "state": "REJECTED"}, "containers": {"cna": {}}}
    )
    row = parse(text)
    assert (row["state"], row["date_published"]) == ("REJECTED", None)


def test_unexpected_ssvc_value_fails() -> None:
    odd = json.loads(json.dumps(SSVC).replace('"poc"', '"maybe"'))
    with pytest.raises(ValueError, match=r"CVE-2026-1.*maybe"):
        parse(record(adp=[odd]))


def test_record_without_an_id_fails_and_names_the_file() -> None:
    with pytest.raises(ValueError, match=r"CVE-2026-1\.json"):
        parse('{"cveMetadata": {}, "containers": {}}')


@pytest.mark.parametrize(("old", "new"), [("slow", "no"), ("rapid", "yes")])
def test_labels_from_ssvc_version_1_are_translated(old: str, new: str) -> None:
    metric = json.loads(json.dumps(SSVC).replace('"yes"', f'"{old}"'))
    assert parse(record(adp=[metric]))["ssvc_automatable"] == new


def test_newest_of_two_ssvc_assessments_wins_whatever_the_order() -> None:
    older = json.loads(
        json.dumps(SSVC).replace("2026-06-15T15", "2026-06-01T15").replace('"poc"', '"none"')
    )
    for metrics in ([SSVC, older], [older, SSVC]):
        assert parse(record(adp=metrics))["ssvc_exploitation"] == "poc"
