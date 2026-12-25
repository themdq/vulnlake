"""`--lake aws` against moto: S3 and Glue, with Iceberg files written by PyArrow.

PyArrow does not use boto3, so moto runs as a local server rather than patching boto3.
"""

import argparse
import gzip
import json
import time
import urllib.request
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import pyarrow as pa
import pytest
from botocore.exceptions import ConnectionClosedError
from botocore.httpsession import URLLib3Session
from moto.glue.exceptions import GlueClientError
from moto.glue.responses import GlueResponse
from moto.server import ThreadedMotoServer
from pyiceberg import catalog as pyiceberg_catalog
from pyiceberg.catalog import Catalog
from pyiceberg.catalog.glue import GlueCatalog
from pyiceberg.exceptions import CommitFailedException

from tests.aws import BUCKET, REGION, fake_credentials
from tests.git_upstream import GitUpstream
from tests.integration.test_daily import commit_catalog, commit_record
from tests.integration.test_worklist import ADVISORIES, save_matches, save_snapshot
from tests.lake import cve_record, item, save_cve_changes, save_epss, save_kev
from vulnlake import cli, dbt, http
from vulnlake.extract import cve, epss, kev, osv
from vulnlake.lake import catalog as lake_catalog
from vulnlake.lake.catalog import glue_catalog, local_catalog
from vulnlake.lake.load import CVE, EPSS, KEV, Source, load
from vulnlake.lake.tables import (
    ASSET_COMPONENT,
    CVE_CHANGE,
    EPSS_DAILY,
    KEV_SNAPSHOT,
    MANIFEST,
    OSV_MATCH,
    TIMESTAMP,
    TableDefinition,
)
from vulnlake.manifest import MANIFEST_SUFFIX, ManifestEntry
from vulnlake.remote_raw import RemoteConflictError, RemoteRaw

DEFINITIONS = (MANIFEST, KEV_SNAPSHOT, EPSS_DAILY, CVE_CHANGE, ASSET_COMPONENT, OSV_MATCH)
TABLES = tuple(definition.name for definition in DEFINITIONS)
NOON = datetime(2026, 12, 1, 12, tzinfo=UTC)
SAMPLES: dict[pa.DataType, Any] = {
    pa.string(): "x",
    pa.bool_(): True,
    pa.float64(): 0.5,
    pa.date32(): NOON.date(),
    TIMESTAMP: NOON,
}


@pytest.fixture
def aws(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    """A bucket and the Glue databases, set up as infra/ does it."""
    fake_credentials(monkeypatch, tmp_path)
    server = ThreadedMotoServer(ip_address="127.0.0.1", port=0, verbose=False)
    server.start()
    try:
        host, port = server.get_host_and_port()
        url = f"http://{host}:{port}"
        urllib.request.urlopen(urllib.request.Request(f"{url}/moto-api/reset", method="POST"))
        monkeypatch.setenv("AWS_ENDPOINT_URL", url)
        monkeypatch.setenv("VULNLAKE_BUCKET", BUCKET)

        def load_catalog(name: str, **properties: Any) -> Catalog:
            if properties["type"] == "glue":  # PyArrow has its own S3 client
                properties |= {"s3.endpoint": url, "s3.force-virtual-addressing": "false"}
            return pyiceberg_catalog.load_catalog(name, **properties)

        monkeypatch.setattr(lake_catalog, "load_catalog", load_catalog)

        boto3.client("s3").create_bucket(Bucket=BUCKET)
        glue = boto3.client("glue")
        for name in ("ops", "bronze", "silver", "gold"):
            location = f"s3://{BUCKET}/warehouse/{name}"
            glue.create_database(DatabaseInput={"Name": name, "LocationUri": location})

        def denied(*_: object) -> None:
            raise AssertionError("the pipeline role may not create a Glue database")

        monkeypatch.setattr(GlueCatalog, "create_namespace", denied)
        yield
    finally:
        server.stop()


def run(data: Path, *command: str, lake: str = "aws") -> None:
    cli.main(["--data-dir", str(data), "--lake", lake, *command])


def rows(catalog: Catalog, table: str) -> list[str]:
    return sorted(map(repr, catalog.load_table(table).scan().to_arrow().to_pylist()))


def cloud_rows(table: str) -> list[str]:
    with glue_catalog(BUCKET, REGION) as catalog:
        return rows(catalog, table)


def raw_files(data: Path) -> list[str]:
    """Raw files on this machine, without their sidecars."""
    return sorted(
        path.name
        for path in (data / "raw").rglob("*")
        if path.is_file() and not path.name.endswith(MANIFEST_SUFFIX)
    )


def uploaded() -> list[str]:
    found = boto3.client("s3").list_objects_v2(Bucket=BUCKET, Prefix="raw/")
    return [object_["Key"] for object_ in found.get("Contents", [])]


@pytest.fixture
def kev_upstream(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> GitUpstream:
    upstream = GitUpstream(tmp_path / "kev")
    monkeypatch.setattr(kev, "URL", upstream.url)
    return upstream


def test_a_second_machine_continues_where_the_first_stopped(
    aws: None,
    kev_upstream: GitUpstream,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    commit_catalog(kev_upstream, ["CVE-2026-0001"])
    run(first, "extract", "kev")
    run(first, "load")
    capsys.readouterr()

    commit_catalog(kev_upstream, ["CVE-2026-0001", "CVE-2026-0002"])
    run(second, "extract", "kev")
    run(second, "load")

    output = capsys.readouterr().out
    assert "kev: 1 new files" in output
    assert "kev: loaded 1 files, 2 rows" in output
    assert len(raw_files(second)) == 1, "the old raw file is not downloaded"
    assert len(cloud_rows("bronze.kev_snapshot")) == 3
    assert not (second / "lake.duckdb").exists()
    assert not (second / "warehouse").exists()


class Killed(BaseException):
    """The process is gone: nothing may catch this."""


class FailingUploads:
    """An S3 client that cannot upload the files of one day."""

    def __init__(self, day: str) -> None:
        self.client, self.day = boto3.client("s3"), day

    def __getattr__(self, name: str) -> Any:
        return getattr(self.client, name)

    def put_object(self, **request: Any) -> Any:
        if self.day in request["Key"]:
            raise ConnectionError("one upload fails")
        return self.client.put_object(**request)


class DyingUploads(FailingUploads):
    """An S3 client whose process is killed after one sidecar. The files of one day are slow."""

    sidecars = 0

    def put_object(self, **request: Any) -> Any:
        if self.day in request["Key"]:
            time.sleep(0.5)
        if self.sidecars:
            raise Killed
        response = self.client.put_object(**request)
        self.sidecars += request["Key"].endswith(MANIFEST_SUFFIX)
        return response


@pytest.fixture
def cve_upstream(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> GitUpstream:
    upstream = GitUpstream(tmp_path / "cves")
    monkeypatch.setattr(cve, "URL", upstream.url)
    return upstream


def cloud_cves() -> list[str]:
    with glue_catalog(BUCKET, REGION) as catalog:
        table = catalog.load_table("bronze.cve_change").scan().to_arrow()
    return sorted(table["cve_id"].to_pylist())


@pytest.mark.parametrize(
    ("client", "error"), [(FailingUploads, ConnectionError), (DyingUploads, Killed)]
)
def test_a_broken_push_from_a_lost_machine_leaves_no_gap(
    aws: None,
    cve_upstream: GitUpstream,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    client: type[FailingUploads],
    error: type[BaseException],
) -> None:
    commit_record(cve_upstream, "CVE-2026-0001", "2026-12-01T00:00:00Z")
    run(tmp_path / "first", "extract", "cve")
    commit_record(cve_upstream, "CVE-2026-0002", "2026-12-02T20:00:00Z")
    commit_record(cve_upstream, "CVE-2026-0003", "2026-12-03T10:00:00Z")
    with monkeypatch.context() as patch, pytest.raises(error):
        broken = RemoteRaw(BUCKET, client("2026-12-02"))  # type: ignore[arg-type]
        patch.setattr(cli, "_remote", lambda: broken)
        run(tmp_path / "lost", "extract", "cve")

    commit_record(cve_upstream, "CVE-2026-0004", "2026-12-04T10:00:00Z")
    run(tmp_path / "new", "extract", "cve")
    run(tmp_path / "new", "load")

    assert cloud_cves() == [f"CVE-2026-000{n}" for n in range(1, 5)]


def test_pull_repairs_a_local_lake_that_has_only_sidecars(
    aws: None, kev_upstream: GitUpstream, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    laptop = tmp_path / "laptop"
    commit_catalog(kev_upstream, ["CVE-2026-0001"])
    run(tmp_path / "hosted", "extract", "kev")
    run(laptop, "extract", "kev")

    with pytest.raises(SystemExit):
        run(laptop, "load", lake="local")
    assert "uv run vulnlake --lake aws pull" in capsys.readouterr().err

    run(laptop, "pull")
    assert "raw: pulled 1 raw files" in capsys.readouterr().out
    run(laptop, "load", lake="local")
    with local_catalog(laptop) as catalog:
        assert len(rows(catalog, "bronze.kev_snapshot")) == 1


def test_pull_needs_the_aws_lake(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="pull: it reads the bucket"):
        run(tmp_path, "pull", lake="local")


@pytest.mark.parametrize("hosted_first", [True, False])
def test_machines_that_extracted_the_same_commits_load_them_once(
    aws: None, cve_upstream: GitUpstream, tmp_path: Path, hosted_first: bool
) -> None:
    laptop, hosted = tmp_path / "laptop", tmp_path / "hosted"
    commit_record(cve_upstream, "CVE-2026-0001", "2026-12-01T00:00:00Z")
    run(laptop, "extract", "cve")
    commit_record(cve_upstream, "CVE-2026-0002", "2026-12-02T10:00:00Z")
    run(laptop, "extract", "cve", lake="local")
    commit_record(cve_upstream, "CVE-2026-0003", "2026-12-02T15:00:00Z")
    run(hosted, "extract", "cve")

    for machine in (hosted, laptop) if hosted_first else (laptop, hosted):
        run(machine, "load")

    assert cloud_cves() == ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]
    run(laptop, "pull")
    run(laptop, "load", lake="local")
    with local_catalog(laptop) as catalog:
        assert len(rows(catalog, "bronze.cve_change")) == 3


@pytest.fixture(params=["local", "aws"])
def two_writers(
    request: pytest.FixtureRequest, aws: None, tmp_path: Path
) -> Iterator[tuple[Catalog, Catalog]]:
    """Two connections to one lake, as two machines or two shells would have."""

    def connect() -> Catalog:
        if request.param == "aws":
            return glue_catalog(BUCKET, REGION)
        return local_catalog(tmp_path / "data")

    with connect() as first, connect() as second:
        yield first, second


@pytest.mark.parametrize("empty", [True, False])
@pytest.mark.parametrize("definition", DEFINITIONS, ids=TABLES)
def test_the_second_of_two_overlapping_writers_fails(
    two_writers: tuple[Catalog, Catalog], definition: TableDefinition, empty: bool
) -> None:
    values = {
        field.name: None if field.nullable else SAMPLES[field.type] for field in definition.schema
    }
    data = pa.Table.from_pylist([values], schema=definition.schema)
    if not empty:
        definition.ensure(two_writers[0]).append(data)
    first, second = (definition.ensure(catalog) for catalog in two_writers)

    first.append(data)
    with pytest.raises(CommitFailedException):
        second.append(data)

    assert len(rows(two_writers[0], definition.name)) == (1 if empty else 2)


def test_a_table_made_before_the_retry_setting_gets_it_once(
    two_writers: tuple[Catalog, Catalog],
) -> None:
    catalog, _ = two_writers
    if not catalog.namespace_exists("bronze"):
        catalog.create_namespace("bronze")
    catalog.create_table(KEV_SNAPSHOT.name, schema=KEV_SNAPSHOT.schema)

    table = KEV_SNAPSHOT.ensure(catalog)

    assert table.properties["commit.retry.num-retries"] == "0"
    assert KEV_SNAPSHOT.ensure(catalog).metadata_location == table.metadata_location


@pytest.mark.parametrize("source", [KEV, CVE], ids=["kev", "cve"])
@pytest.mark.parametrize("same_source", [True, False])
def test_the_next_run_repairs_a_load_that_lost_to_another(
    two_writers: tuple[Catalog, Catalog], tmp_path: Path, source: Source, same_source: bool
) -> None:
    """With another source, bronze is written, and only the shared manifest is refused."""
    first, second = two_writers
    raw = tmp_path / "raw-files"
    save_kev(raw, NOON, [item("CVE-1-1")])
    save_cve_changes(raw, [(NOON, cve_record("CVE-1-1", 5.0))])
    save_epss(raw, NOON, {"CVE-1-1": 0.2})
    other = source if same_source else EPSS

    def meanwhile(_: ManifestEntry) -> None:
        load(first, raw / "raw", other)

    with pytest.raises(CommitFailedException):
        load(second, raw / "raw", source, fetch=meanwhile)
    load(second, raw / "raw", source)

    assert len(rows(first, source.table.name)) == 1
    manifest = first.load_table("ops.manifest").scan().to_arrow()["path"].to_pylist()
    assert len(manifest) == len(set(manifest)) == (1 if same_source else 2)


@pytest.fixture
def lose_response(aws: None, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Name a Glue table here, and its next update is applied but looks like a broken connection."""
    armed: list[str] = []
    update_table, send = GlueResponse.update_table, URLLib3Session.send

    def checked_update(self: GlueResponse) -> Any:
        """moto ignores VersionId. Glue refuses an update that names an older version."""
        name = self._get_param("TableInput")["Name"]
        table = self.glue_backend.get_table(self._get_param("DatabaseName"), name)
        if str(self._get_param("VersionId")) != str(table.as_dict()["VersionId"]):
            raise GlueClientError("ConcurrentModificationException", "stale version")
        return update_table(self)

    def lossy_send(self: URLLib3Session, request: Any) -> Any:
        response = send(self, request)
        if b"UpdateTable" in request.headers.get("X-Amz-Target", b""):
            name = json.loads(request.body)["TableInput"]["Name"]
            if name in armed:
                armed.remove(name)
                raise ConnectionClosedError(endpoint_url=request.url)
        return response

    monkeypatch.setattr(GlueResponse, "update_table", checked_update)
    monkeypatch.setattr(URLLib3Session, "send", lossy_send)
    return armed


@pytest.mark.parametrize("table", ["bronze.cve_change", "bronze.kev_snapshot", "ops.manifest"])
def test_a_lost_glue_response_leaves_a_table_that_the_next_run_completes(
    lose_response: list[str], tmp_path: Path, table: str
) -> None:
    save_kev(tmp_path, NOON, [item("CVE-1-1")])
    save_cve_changes(tmp_path, [(NOON, cve_record("CVE-1-1", 5.0))])
    source = KEV if table == KEV.table.name else CVE
    with glue_catalog(BUCKET, REGION) as catalog:
        for definition in DEFINITIONS:  # so that the lost update is the one that adds rows
            definition.ensure(catalog)
        lose_response.append(table.split(".")[1])
        with pytest.raises((ConnectionClosedError, CommitFailedException)):
            load(catalog, tmp_path / "raw", source)
    assert not lose_response

    assert len(cloud_rows(table)) == 1, "the update was applied, and its files are still there"

    with glue_catalog(BUCKET, REGION) as catalog:
        load(catalog, tmp_path / "raw", source)
    assert len(cloud_rows(source.table.name)) == 1
    assert len(cloud_rows("ops.manifest")) == 1


def test_a_crash_between_push_and_load_is_recovered_on_another_machine(
    aws: None,
    kev_upstream: GitUpstream,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    commit_catalog(kev_upstream, ["CVE-2026-0001"])
    run(tmp_path / "first", "extract", "kev")  # and the machine is gone before the load

    run(tmp_path / "second", "load")

    assert "kev: loaded 1 files, 1 rows" in capsys.readouterr().out
    assert len(cloud_rows("bronze.kev_snapshot")) == 1
    with glue_catalog(BUCKET, REGION) as catalog:
        location = catalog.load_table("bronze.kev_snapshot").location()
    assert location == f"s3://{BUCKET}/warehouse/bronze/kev_snapshot"


def test_load_pushes_raw_files_before_it_loads_them(aws: None, tmp_path: Path) -> None:
    save_kev(tmp_path / "data", NOON, [item("CVE-1-1")])

    run(tmp_path / "data", "load")

    (raw, sidecar) = uploaded()
    assert sidecar == raw + MANIFEST_SUFFIX
    assert len(cloud_rows("bronze.kev_snapshot")) == 1


def conflicting_raw_file(data: Path) -> None:
    """A raw file whose key in S3 already holds something else, so a push fails."""
    save_kev(data, NOON, [item("CVE-1-1")])
    (raw,) = (data / "raw").rglob("kev.json")
    key = f"raw/{raw.relative_to(data / 'raw').as_posix()}"
    boto3.client("s3").put_object(Bucket=BUCKET, Key=key, Body=b"other")


def nothing_is_loaded() -> None:
    with glue_catalog(BUCKET, REGION) as catalog:
        assert not catalog.table_exists("bronze.kev_snapshot")
        assert not catalog.table_exists("ops.manifest")


def test_load_loads_nothing_if_the_push_fails(aws: None, tmp_path: Path) -> None:
    conflicting_raw_file(tmp_path / "data")

    with pytest.raises(RemoteConflictError):
        run(tmp_path / "data", "load")

    nothing_is_loaded()


def test_a_missing_epss_day_fails_but_what_arrived_is_pushed(
    aws: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    yesterday = datetime.now(UTC).date() - timedelta(days=1)

    def get(url: str) -> bytes | None:
        return gzip.compress(b"cve,epss\nCVE-1-1,0") if str(yesterday) in url else None

    monkeypatch.setattr(http, "get", get)
    before = str(yesterday - timedelta(days=1))

    with pytest.raises(SystemExit):
        run(tmp_path / "data", "extract", "epss", "--from", before)

    assert len(uploaded()) == 2


@pytest.fixture
def daily_sources(
    kev_upstream: GitUpstream, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One KEV version, one CVE record, no OSV matches and no EPSS file on any day."""
    cve_list = GitUpstream(tmp_path / "cves")
    commit_catalog(kev_upstream, ["CVE-2026-0001"])
    commit_record(cve_list, "CVE-2026-0001", "2026-12-01T00:00:00Z")
    monkeypatch.setattr(cve, "URL", cve_list.url)
    monkeypatch.setattr(http, "get", lambda _: None)
    monkeypatch.setattr(
        http,
        "post",
        lambda _, body: json.dumps({"results": [{} for _ in json.loads(body)["queries"]]}).encode(),
    )


def test_daily_with_an_epss_gap_still_loads_and_builds_then_fails(
    aws: None,
    daily_sources: None,
    dbt_calls: list[tuple[tuple[str, ...], str]],
    tmp_path: Path,
) -> None:
    yesterday = str(datetime.now(UTC).date() - timedelta(days=1))

    with pytest.raises(SystemExit) as stop:
        run(tmp_path / "data", "daily", "--from", yesterday)

    assert stop.value.code == 1
    assert len(cloud_rows("bronze.kev_snapshot")) == 1
    assert len(cloud_rows("bronze.cve_change")) == 1
    assert dbt_calls == [(("build",), "aws")]


@pytest.mark.parametrize("failing", [["kev"], ["cve"], ["osv"], ["epss"], ["kev", "osv"]])
def test_daily_loads_what_arrived_and_names_the_sources_that_failed(
    aws: None,
    daily_sources: None,
    dbt_calls: list[tuple[tuple[str, ...], str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
    failing: list[str],
) -> None:
    def broken(*_: object, **__: object) -> None:
        raise ConnectionError("source is down")

    for source in failing:
        monkeypatch.setattr(
            {"kev": kev, "cve": cve, "osv": osv, "epss": epss}[source], "extract", broken
        )

    with pytest.raises(SystemExit) as stop:
        run(tmp_path / "data", "daily", "--from", str(datetime.now(UTC).date()))

    assert stop.value.code == 1
    assert capsys.readouterr().err == f"daily: failed sources: {', '.join(failing)}\n"
    assert caplog.text.count("ConnectionError: source is down") == len(failing)
    assert len(cloud_rows("bronze.kev_snapshot")) == ("kev" not in failing)
    assert len(cloud_rows("bronze.cve_change")) == ("cve" not in failing)
    assert dbt_calls == [(("build",), "aws")]


def test_daily_does_not_build_after_a_failed_load_and_names_each_failed_source_once(
    aws: None,
    daily_sources: None,
    dbt_calls: list[tuple[tuple[str, ...], str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """KEV can be neither fetched nor loaded. The CVE List has nothing new, and cannot be loaded."""
    for source in ("kev", "cve"):
        run(tmp_path / "first", "extract", source)
    for key in uploaded():
        if not key.endswith(MANIFEST_SUFFIX):
            boto3.client("s3").delete_object(Bucket=BUCKET, Key=key)
    capsys.readouterr()

    def broken(*_: object, **__: object) -> None:
        raise ConnectionError("source is down")

    monkeypatch.setattr(kev, "extract", broken)

    with pytest.raises(SystemExit) as stop:
        run(tmp_path / "second", "daily", "--from", str(datetime.now(UTC).date()))

    assert stop.value.code == 1
    assert capsys.readouterr().err == "daily: failed sources: kev, cve\n"
    assert len(cloud_rows("bronze.asset_component")) > 0, "the others are loaded anyway"
    assert dbt_calls == []


@pytest.mark.parametrize("command", ["load", "daily"])
def test_a_load_that_lost_to_another_writer_stops_at_once(
    aws: None,
    daily_sources: None,
    dbt_calls: list[tuple[tuple[str, ...], str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    command: str,
) -> None:
    data = tmp_path / "data"
    run(data, "extract", "kev")
    run(data, "extract", "cve")

    def meanwhile(_: RemoteRaw, raw_root: Path, entry: ManifestEntry) -> None:
        with glue_catalog(BUCKET, REGION) as other:
            load(other, raw_root, KEV)

    monkeypatch.setattr(RemoteRaw, "fetch", meanwhile)
    options = ["--from", str(datetime.now(UTC).date())] if command == "daily" else []
    with pytest.raises(CommitFailedException):
        run(data, command, *options)

    assert len(cloud_rows("bronze.kev_snapshot")) == 1
    with glue_catalog(BUCKET, REGION) as catalog:
        assert not catalog.table_exists("bronze.cve_change"), "the next source was not tried"
    assert dbt_calls == []


def test_daily_loads_nothing_if_the_push_fails(
    aws: None,
    daily_sources: None,
    dbt_calls: list[tuple[tuple[str, ...], str]],
    tmp_path: Path,
) -> None:
    data = tmp_path / "data"
    conflicting_raw_file(data)
    today = str(datetime.now(UTC).date())

    with pytest.raises(RemoteConflictError):
        run(data, "daily", "--from", today)

    nothing_is_loaded()
    assert dbt_calls == []


def test_daily_extracts_pushes_loads_and_builds(
    aws: None,
    daily_sources: None,
    dbt_calls: list[tuple[tuple[str, ...], str]],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    today = str(datetime.now(UTC).date())  # no file yet, and that is not an error

    run(tmp_path / "data", "daily", "--from", today)

    output = capsys.readouterr().out
    assert output.count("raw: pulled") == 1
    assert output.count("raw: pushed 4 files") == 1
    assert output.count("cve: loaded 1 files, 1 rows") == 1
    assert output.endswith("dbt: build passed\n")
    assert dbt_calls == [(("build",), "aws")]
    assert not (tmp_path / "data" / "lake.duckdb").exists()


def test_the_same_raw_files_give_the_same_rows_on_both_lakes(aws: None, tmp_path: Path) -> None:
    data = tmp_path / "data"
    save_kev(data, NOON, [item("CVE-1-1")])
    save_epss(data, NOON, {"CVE-1-1": 0.2, "CVE-1-2": 0.01})
    save_cve_changes(data, [(NOON, cve_record("CVE-1-1", 5.0, "active"))])
    assets = [{"id": "web", "is_exposed": True, "lockfile": "pillow==10.0.0"}]
    save_snapshot(data, "inventory", NOON, json.dumps({"assets": assets}).encode())
    save_matches(data, NOON, ADVISORIES)
    run(data, "load", lake="local")
    RemoteRaw(BUCKET).push(data / "raw")
    run(tmp_path / "hosted", "load")

    with local_catalog(data) as local:
        for table in TABLES:
            expected = rows(local, table)
            assert expected, f"{table} is not covered"
            assert cloud_rows(table) == expected, table


@pytest.mark.parametrize("command", [["backtest", "--no-fetch"], ["worklist", "web"]])
def test_commands_that_read_the_local_extract_say_so(command: list[str], tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match=f"{command[0]}: run it locally"):
        run(tmp_path, *command)


@pytest.fixture
def dbt_calls(monkeypatch: pytest.MonkeyPatch) -> list[tuple[tuple[str, ...], str]]:
    """What dbt was asked to do, and on which lake. moto has no Athena to run it on."""
    calls: list[tuple[tuple[str, ...], str]] = []

    def fake_run(_: Path, *args: str, lake: str = "local", **__: Any) -> str:
        calls.append((args, lake))
        return '{"show": []}'

    monkeypatch.setattr(dbt, "run", fake_run)
    return calls


@pytest.mark.parametrize(
    ("command", "first"),
    [
        (["build"], "build"),
        (["dbt", "test", "--select", "kev_history"], "test"),
        (["as-of", "2026-09-01", "CVE-2023-20867"], "--quiet"),
    ],
)
def test_dbt_commands_run_on_athena_and_write_nothing_locally(
    command: list[str],
    first: str,
    dbt_calls: list[tuple[tuple[str, ...], str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VULNLAKE_BUCKET", BUCKET)

    run(tmp_path / "data", *command)

    ((args, lake),) = dbt_calls
    assert (args[0], lake) == (first, "aws")
    assert not (tmp_path / "data").exists(), "no Parquet extract"


def test_a_command_added_later_is_refused_on_aws_until_allowed() -> None:
    with pytest.raises(SystemExit, match="publish: not available on aws yet"):
        cli._check_aws(argparse.Namespace(command="publish"))


def test_check_sources_is_allowed_on_aws_without_a_bucket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VULNLAKE_BUCKET", raising=False)

    cli._check_aws(argparse.Namespace(command="check-sources"))


@pytest.mark.parametrize(
    "command",
    [
        ["load"],
        ["pull"],
        ["daily"],
        ["extract", "kev"],
        ["build"],
        ["dbt", "build"],
        ["as-of", "2026-09-01", "CVE-2023-20867"],
    ],
)
def test_aws_needs_a_bucket(
    command: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("VULNLAKE_BUCKET", raising=False)

    with pytest.raises(SystemExit, match="set VULNLAKE_BUCKET"):
        run(tmp_path, *command)


@pytest.mark.parametrize("command", [["load"], ["pull"], ["daily"], ["extract", "kev"]])
def test_commands_that_use_the_real_raw_files_refuse_a_schema_prefix(
    command: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only dbt knows the prefix, so these would use the real raw files and bronze."""

    def reached(*_: object) -> None:
        raise AssertionError("AWS was reached")

    monkeypatch.setattr(cli, "_remote", reached)
    monkeypatch.setenv("VULNLAKE_BUCKET", BUCKET)
    monkeypatch.setenv("VULNLAKE_SCHEMA_PREFIX", "dev_0123abcd_")

    with pytest.raises(SystemExit, match=f"{command[0]}: unset VULNLAKE_SCHEMA_PREFIX"):
        run(tmp_path, *command)
