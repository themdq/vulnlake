import json
import logging
from datetime import UTC, date, datetime
from typing import Any

import pytest

from vulnlake.manifest import ManifestEntry
from vulnlake.parse import kev

ENTRY = ManifestEntry(
    run_id="run-1",
    source="kev",
    source_version="abc123",
    source_date=date(2026, 12, 23),
    known_at=datetime(2026, 12, 23, 19, 50, 11, tzinfo=UTC),
    fetched_at=datetime(2026, 12, 24, tzinfo=UTC),
    sha256="",
    path="",
    status="ok",
)


def item(**changes: Any) -> dict[str, Any]:
    return {
        "cveID": "CVE-2023-20867",
        "vendorProject": "VMware",
        "product": "Tools",
        "vulnerabilityName": "VMware Tools Authentication Bypass Vulnerability",
        "dateAdded": "2023-06-23",
        "shortDescription": "An authentication bypass.",
        "requiredAction": "Apply updates.",
        "dueDate": "2023-07-14",
        "knownRansomwareCampaignUse": "Known",
        "forensicTriage": "No",
        "notes": "https://example.com",
        "cwes": ["CWE-287"],
    } | changes


def parse(*items: dict[str, Any]) -> list[dict[str, Any]]:
    content = json.dumps({"count": len(items), "vulnerabilities": items}).encode()
    rows: list[dict[str, Any]] = kev.parse(content, ENTRY).to_pylist()
    return rows


def test_catalog_entry_becomes_a_typed_row_with_lineage() -> None:
    assert parse(item()) == [
        {
            "commit_sha": "abc123",
            "cve_id": "CVE-2023-20867",
            "known_at": ENTRY.known_at,
            "vendor_project": "VMware",
            "product": "Tools",
            "vulnerability_name": "VMware Tools Authentication Bypass Vulnerability",
            "date_added": date(2023, 6, 23),
            "due_date": date(2023, 7, 14),
            "short_description": "An authentication bypass.",
            "required_action": "Apply updates.",
            "ransomware_use": "Known",
            "forensic_triage": "No",
            "notes": "https://example.com",
            "cwes": ["CWE-287"],
            "extra_json": None,
            "run_id": "run-1",
        }
    ]


def test_optional_field_that_did_not_exist_yet_is_null() -> None:
    old = item()
    del old["forensicTriage"]

    assert parse(old)[0]["forensic_triage"] is None


def test_unknown_field_is_kept_and_warned_about_once(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        rows = parse(item(newField=[1]), item(cveID="CVE-2023-1", newField=[2]))

    assert [row["extra_json"] for row in rows] == ['{"newField": [1]}', '{"newField": [2]}']
    assert caplog.messages == ["kev abc123: unknown fields kept in extra_json: newField"]


def test_missing_required_field_fails_and_names_the_field_and_cve() -> None:
    broken = item()
    del broken["dueDate"]

    with pytest.raises(ValueError, match=r"CVE-2023-20867.*dueDate"):
        parse(broken)


def test_duplicate_cve_in_one_snapshot_fails() -> None:
    with pytest.raises(ValueError, match=r"duplicate.*CVE-2023-20867"):
        parse(item(), item())


def test_file_without_a_vulnerability_list_fails() -> None:
    with pytest.raises(ValueError, match="vulnerabilities"):
        kev.parse(b"{}", ENTRY)
