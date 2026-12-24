"""Asset inventory and OSV matches: fetch, save and parse."""

import json
from compression import zstd
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from vulnlake.extract import inventory, osv
from vulnlake.manifest import ManifestEntry
from vulnlake.parse import inventory as parse_inventory
from vulnlake.parse import osv as parse_osv

NOW = datetime(2026, 12, 1, 18, tzinfo=UTC)
LOCKFILE = """\
# made by uv
Flask_Cors==4.0.2
    # via superset
pillow[extra]==10.0.0 ; python_version > "3"
"""


def advisory(osv_id: str, **changes: Any) -> dict[str, Any]:
    affected = {
        "package": {"name": "flask-cors", "ecosystem": "PyPI"},
        "ranges": [
            {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abc123"}]},
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "6.0.0"}]},
        ],
    }
    return {
        "id": osv_id,
        "modified": "2026-09-10T03:50:56Z",
        "summary": "s",
        "affected": [affected],
    } | changes


class FakeOsv:
    def __init__(self, results: list[dict[str, Any]], advisories: list[dict[str, Any]]) -> None:
        self.results = results
        self.advisories = {item["id"]: item for item in advisories}
        self.posted: list[Any] = []

    def post(self, url: str, body: bytes) -> bytes:
        self.posted.append(json.loads(body))
        return json.dumps({"results": self.results}).encode()

    def get(self, url: str) -> bytes | None:
        found = self.advisories.get(url.rsplit("/", 1)[1])
        return json.dumps(found).encode() if found else None


def config(folder: Path, exposed: bool = True) -> Path:
    (folder / "lock.txt").write_text(LOCKFILE)
    path = folder / "assets.yml"
    path.write_text(f"assets:\n  - {{id: web, is_exposed: {exposed}, lockfile: lock.txt}}\n")
    return path


def entry(content: bytes = b"") -> ManifestEntry:
    return ManifestEntry(
        run_id="r",
        source="osv",
        source_version="v1",
        source_date=date(2026, 12, 1),
        known_at=NOW,
        fetched_at=NOW,
        sha256="",
        path="",
        status="ok",
    )


def test_lockfile_becomes_components_with_normalized_purls(tmp_path: Path) -> None:
    (saved,) = inventory.extract(config(tmp_path), tmp_path / "raw", NOW)
    rows = parse_inventory.parse((tmp_path / "raw" / saved.path).read_bytes(), saved).to_pylist()

    assert [(r["asset_id"], r["is_exposed"], r["purl"], r["version"]) for r in rows] == [
        ("web", True, "pkg:pypi/flask-cors@4.0.2", "4.0.2"),
        ("web", True, "pkg:pypi/pillow@10.0.0", "10.0.0"),
    ]


@pytest.mark.parametrize("line", ["requests>=2", "requests", "git+https://example.com/x.git"])
def test_an_unpinned_requirement_is_an_error_not_a_silent_skip(line: str) -> None:
    with pytest.raises(ValueError, match="not pinned"):
        parse_inventory.components(line)


def test_inventory_is_saved_again_only_when_it_changes(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    assert len(inventory.extract(config(tmp_path), raw, NOW)) == 1
    assert inventory.extract(config(tmp_path), raw, NOW + timedelta(days=1)) == []
    changed = inventory.extract(config(tmp_path, exposed=False), raw, NOW + timedelta(days=2))
    assert len(changed) == 1


def test_osv_snapshot_holds_every_match_and_is_saved_only_on_change(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    fake = FakeOsv([{"vulns": [{"id": "GHSA-1"}]}, {}], [advisory("GHSA-1")])
    purls = ["pkg:pypi/flask-cors@4.0.2", "pkg:pypi/pillow@10.0.0"]

    (saved,) = osv.extract(purls, raw, NOW, get=fake.get, post=fake.post)

    assert fake.posted == [{"queries": [{"package": {"purl": purl}} for purl in purls]}]
    snapshot = json.loads(zstd.decompress((raw / saved.path).read_bytes()))
    assert snapshot["matches"] == {purls[0]: ["GHSA-1"], purls[1]: []}
    assert saved.known_at == NOW
    later = NOW + timedelta(days=1)
    assert osv.extract(purls, raw, later, get=fake.get, post=fake.post) == []


@pytest.mark.parametrize(
    "fake",
    [
        FakeOsv([{"vulns": [{"id": "GHSA-1"}], "next_page_token": "x"}], [advisory("GHSA-1")]),
        FakeOsv([{"vulns": [{"id": "GHSA-1"}]}], []),
        FakeOsv([], []),
    ],
    ids=["more pages", "advisory missing", "too few results"],
)
def test_an_incomplete_answer_saves_nothing(tmp_path: Path, fake: FakeOsv) -> None:
    with pytest.raises(ValueError, match="osv"):
        osv.extract(["pkg:pypi/a@1"], tmp_path / "raw", NOW, get=fake.get, post=fake.post)
    assert not (tmp_path / "raw").exists()


def parsed(*advisories: dict[str, Any]) -> list[dict[str, Any]]:
    purl = "pkg:pypi/flask-cors@4.0.2"
    snapshot = {
        "matches": {purl: [item["id"] for item in advisories]},
        "advisories": {item["id"]: item for item in advisories},
    }
    content = zstd.compress(json.dumps(snapshot).encode())
    rows: list[dict[str, Any]] = parse_osv.parse(content, entry()).to_pylist()
    return rows


def test_advisories_give_one_row_per_cve() -> None:
    rows = parsed(
        advisory("GHSA-1", aliases=["CVE-1-1", "PYSEC-1"]),
        advisory("GHSA-2", aliases=["CVE-1-2", "CVE-1-3"]),
        advisory("GHSA-3"),
        advisory("GHSA-4", aliases=["CVE-1-4"], withdrawn="2026-11-01T00:00:00Z"),
    )
    assert [(row["osv_id"], row["cve_id"]) for row in rows] == [
        ("GHSA-1", "CVE-1-1"),
        ("GHSA-2", "CVE-1-2"),
        ("GHSA-2", "CVE-1-3"),
        ("GHSA-3", None),
    ]
    assert rows[0]["fixed_in"] == ["6.0.0"], "commit hashes are not versions"


def test_new_advisory_field_warns_and_a_missing_required_one_fails(
    caplog: pytest.LogCaptureFixture,
) -> None:
    parsed(advisory("GHSA-1", brand_new=1))
    assert "brand_new" in caplog.text
    with pytest.raises(ValueError, match="affected"):
        parsed(advisory("GHSA-1", affected=None))
