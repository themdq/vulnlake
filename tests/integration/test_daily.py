"""The daily command, after the local copy has fallen behind."""

import gzip
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import duckdb
import pytest

from tests.git_upstream import GitUpstream
from vulnlake import cli, http
from vulnlake.extract import cve, kev

TODAY = datetime.now(UTC).date()


def commit_catalog(repo: GitUpstream, cves: list[str]) -> None:
    items = [
        {
            "cveID": cve,
            "vendorProject": "v",
            "product": "p",
            "vulnerabilityName": "n",
            "dateAdded": "2026-06-01",
            "shortDescription": "d",
            "requiredAction": "a",
            "dueDate": "2026-12-25",
            "knownRansomwareCampaignUse": "Unknown",
        }
        for cve in cves
    ]
    when = f"2026-06-0{len(cves)}T00:00:00Z"  # before the backtest window
    repo.commit({kev.FILENAME: json.dumps({"vulnerabilities": items})}, when)


def commit_record(repo: GitUpstream, cve_id: str, when: str) -> None:
    record = {"cveMetadata": {"cveId": cve_id, "state": "PUBLISHED"}, "containers": {"cna": {}}}
    name = f"cves/2026/0xxx/{cve_id}.json"
    repo.commit({name: json.dumps(record)}, when)


def test_daily_catches_up_after_three_missed_days(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    upstream = GitUpstream(tmp_path / "kev")
    cve_list = GitUpstream(tmp_path / "cves")
    published = [TODAY - timedelta(days=4)]

    def get(url: str) -> bytes | None:
        for day in published:
            if str(day) in url:
                header = f"#model_version:v9,score_date:{day}T12:00:00Z"
                text = f"{header}\ncve,epss,percentile\nCVE-1-1,0,0"
                return gzip.compress(text.encode())
        return None

    monkeypatch.setattr(kev, "URL", upstream.url)
    monkeypatch.setattr(cve, "URL", cve_list.url)
    monkeypatch.setattr(http, "get", get)

    def post(url: str, body: bytes) -> bytes:
        return json.dumps({"results": [{} for _ in json.loads(body)["queries"]]}).encode()

    monkeypatch.setattr(http, "post", post)
    daily = ["--data-dir", str(tmp_path / "data"), "daily", "--from", str(published[0])]

    commit_catalog(upstream, ["CVE-2026-0001"])
    commit_record(cve_list, "CVE-2026-0001", "2026-12-01T00:00:00Z")
    with pytest.raises(SystemExit):  # three past days are missing, and it says so
        cli.main(daily)
    assert stale(tmp_path) == (1, 1), "what did arrive is loaded anyway"

    commit_catalog(upstream, ["CVE-2026-0001", "CVE-2026-0002"])
    commit_record(cve_list, "CVE-2026-0002", "2026-12-02T00:00:00Z")
    published += [TODAY - timedelta(days=n) for n in range(4)]
    cli.main(daily)

    assert stale(tmp_path) == (2, 5)

    (tmp_path / "data" / "extract" / "gold.cve_signal.parquet").unlink()
    cli.main(["--data-dir", str(tmp_path / "data"), "build"])
    assert (tmp_path / "data" / "extract" / "gold.cve_signal.parquet").exists()


def stale(tmp_path: Path) -> tuple[int, int]:
    with duckdb.connect(str(tmp_path / "data" / "lake.duckdb"), read_only=True) as connection:
        query = """
            select (select count(*) from silver.kev_history where is_current),
                   (select count(distinct score_date) from silver.epss_daily)
        """
        ((kev_rows, epss_days),) = connection.execute(query).fetchall()
    return kev_rows, epss_days
