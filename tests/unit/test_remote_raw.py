"""Raw files in S3, faked with moto."""

import os
import time
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws
from mypy_boto3_s3 import S3Client

from tests.aws import BUCKET, REGION, fake_credentials
from vulnlake.manifest import MANIFEST_SUFFIX, ManifestEntry, read_entries
from vulnlake.raw_store import RawStore
from vulnlake.remote_raw import RemoteConflictError, RemoteRaw

WHEN = datetime(2026, 12, 1, tzinfo=UTC)


@pytest.fixture
def s3(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[S3Client]:
    fake_credentials(monkeypatch, tmp_path)
    with mock_aws():
        client = boto3.client("s3", region_name=REGION)
        client.create_bucket(Bucket=BUCKET)
        yield client


def save(
    root: Path,
    content: bytes = b"{}",
    run_id: str = "run-1",
    source: str = "kev",
    known_at: datetime = WHEN,
) -> ManifestEntry:
    return RawStore(root).save(
        source=source,
        source_version=run_id,
        source_date=known_at.date(),
        run_id=run_id,
        filename=f"{source}.json",
        content=content,
        known_at=known_at,
        fetched_at=WHEN,
    )


def stored(s3: S3Client, key: str) -> bytes:
    return s3.get_object(Bucket=BUCKET, Key=key)["Body"].read()


def keys(s3: S3Client) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=BUCKET)
    return [found["Key"] for page in pages for found in page.get("Contents", [])]


class Flaky:
    """An S3 client whose first uploads of matching keys fail with this error code."""

    def __init__(self, client: S3Client, suffix: str, code: str, times: int = 1) -> None:
        self.client, self.suffix, self.code, self.times = client, suffix, code, times

    def __getattr__(self, name: str) -> Any:
        return getattr(self.client, name)

    def put_object(self, **request: Any) -> Any:
        if self.times and request["Key"].endswith(self.suffix):
            self.times -= 1
            raise ClientError({"Error": {"Code": self.code, "Message": "no"}}, "PutObject")
        return self.client.put_object(**request)


def test_push_uploads_each_raw_file_and_its_sidecar(s3: S3Client, tmp_path: Path) -> None:
    entry = save(tmp_path, b"raw")

    assert RemoteRaw(BUCKET, s3).push(tmp_path) == 1

    assert keys(s3) == [f"raw/{entry.path}", f"raw/{entry.path}{MANIFEST_SUFFIX}"]
    assert stored(s3, f"raw/{entry.path}") == b"raw"


def test_a_rerun_uploads_nothing(s3: S3Client, tmp_path: Path) -> None:
    save(tmp_path)
    RemoteRaw(BUCKET, s3).push(tmp_path)
    no_uploads = Flaky(s3, "", "AccessDenied", times=100)

    assert RemoteRaw(BUCKET, no_uploads).push(tmp_path) == 0  # type: ignore[arg-type]


def test_a_push_stopped_before_the_sidecar_is_finished_by_the_next(
    s3: S3Client, tmp_path: Path
) -> None:
    entry = save(tmp_path)
    broken = Flaky(s3, MANIFEST_SUFFIX, "InternalError")
    with pytest.raises(ClientError):
        RemoteRaw(BUCKET, broken).push(tmp_path)  # type: ignore[arg-type]
    assert keys(s3) == [f"raw/{entry.path}"], "the raw file goes first"

    assert RemoteRaw(BUCKET, s3).push(tmp_path) == 1
    assert len(keys(s3)) == 2


@pytest.mark.parametrize("suffix", ["kev.json", MANIFEST_SUFFIX])
def test_push_never_replaces_a_different_object(s3: S3Client, tmp_path: Path, suffix: str) -> None:
    entry = save(tmp_path)
    key = f"raw/{entry.path}" + ("" if suffix == "kev.json" else suffix)
    s3.put_object(Bucket=BUCKET, Key=key, Body=b"other")
    remote = RemoteRaw(BUCKET, s3)

    if suffix == MANIFEST_SUFFIX:
        # A sidecar in S3 marks the file as pushed, so nothing is even tried.
        assert remote.push(tmp_path) == 0
    else:
        with pytest.raises(RemoteConflictError, match=key):
            remote.push(tmp_path)

    assert stored(s3, key) == b"other"


def test_a_sidecar_that_another_process_just_wrote_is_compared(
    s3: S3Client, tmp_path: Path
) -> None:
    entry = save(tmp_path)
    key = f"raw/{entry.path}{MANIFEST_SUFFIX}"

    class Race(Flaky):
        def put_object(self, **request: Any) -> Any:
            if request["Key"] == key:
                self.client.put_object(Bucket=BUCKET, Key=key, Body=body)
            return self.client.put_object(**request)

    body = (tmp_path / f"{entry.path}{MANIFEST_SUFFIX}").read_bytes()
    assert RemoteRaw(BUCKET, Race(s3, "", "")).push(tmp_path) == 0  # type: ignore[arg-type]

    s3.delete_object(Bucket=BUCKET, Key=key)
    body = b"other"
    with pytest.raises(RemoteConflictError):
        RemoteRaw(BUCKET, Race(s3, "", "")).push(tmp_path)  # type: ignore[arg-type]


@pytest.fixture
def pauses(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """The pauses asked for, without waiting for them."""
    asked: list[float] = []
    monkeypatch.setattr(time, "sleep", asked.append)
    return asked


def test_a_conditional_write_clash_is_retried(
    s3: S3Client, tmp_path: Path, pauses: list[float]
) -> None:
    save(tmp_path)
    busy = Flaky(s3, "kev.json", "ConditionalRequestConflict")

    assert RemoteRaw(BUCKET, busy).push(tmp_path) == 1  # type: ignore[arg-type]
    assert len(keys(s3)) == 2
    assert len(pauses) == 1


def test_a_clash_that_does_not_end_is_an_error_after_growing_pauses(
    s3: S3Client, tmp_path: Path, pauses: list[float]
) -> None:
    save(tmp_path)
    busy = Flaky(s3, "kev.json", "ConditionalRequestConflict", times=100)

    with pytest.raises(ClientError, match="ConditionalRequestConflict"):
        RemoteRaw(BUCKET, busy).push(tmp_path)  # type: ignore[arg-type]

    assert pauses == [0.5, 1, 2, 4]
    assert keys(s3) == []


def test_push_refuses_a_raw_file_that_does_not_match_its_sidecar(
    s3: S3Client, tmp_path: Path
) -> None:
    entry = save(tmp_path, b"raw")
    (tmp_path / entry.path).write_bytes(b"damaged")

    with pytest.raises(ValueError, match=f"{entry.path} does not match its recorded hash"):
        RemoteRaw(BUCKET, s3).push(tmp_path)

    assert keys(s3) == []


def sidecars(s3: S3Client) -> list[str]:
    """Raw paths whose sidecar is in S3."""
    found = [key for key in keys(s3) if key.endswith(MANIFEST_SUFFIX)]
    return [key.removeprefix("raw/").removesuffix(MANIFEST_SUFFIX) for key in found]


@pytest.mark.parametrize("suffix", ["cve.json", MANIFEST_SUFFIX])
def test_a_failed_upload_holds_back_newer_files_of_its_source_only(
    s3: S3Client, tmp_path: Path, suffix: str
) -> None:
    """An extractor continues from the newest sidecar, so a gap before it is never filled."""
    # The run ids sort against the dates, so only `known_at` gives the right order.
    oldest = save(tmp_path, run_id="run-3", source="cve")
    middle = save(tmp_path, run_id="run-2", source="cve", known_at=WHEN + timedelta(hours=1))
    save(tmp_path, run_id="run-1", source="cve", known_at=WHEN + timedelta(hours=2))
    other = save(tmp_path, source="kev")
    broken = Flaky(s3, f"{middle.path}{suffix.removeprefix('cve.json')}", "InternalError")

    with pytest.raises(ClientError, match="InternalError"):
        RemoteRaw(BUCKET, broken).push(tmp_path)  # type: ignore[arg-type]
    assert sidecars(s3) == [oldest.path, other.path]

    assert RemoteRaw(BUCKET, s3).push(tmp_path) == 2
    assert len(sidecars(s3)) == 4


def test_every_source_that_failed_is_reported(s3: S3Client, tmp_path: Path) -> None:
    save(tmp_path, source="cve")
    save(tmp_path, source="kev")
    broken = Flaky(s3, ".json", "InternalError", times=2)

    with pytest.raises(ExceptionGroup) as failed:
        RemoteRaw(BUCKET, broken).push(tmp_path)  # type: ignore[arg-type]

    assert len(failed.value.exceptions) == 2


def test_a_sidecar_whose_raw_file_is_nowhere_holds_back_newer_ones(
    s3: S3Client, tmp_path: Path
) -> None:
    entry = save(tmp_path)
    save(tmp_path, run_id="run-2", known_at=WHEN + timedelta(days=1))
    (tmp_path / entry.path).unlink()

    with pytest.raises(FileNotFoundError, match=f"{entry.path} .*bucket it came from"):
        RemoteRaw(BUCKET, s3).push(tmp_path)

    assert sidecars(s3) == []


def test_pull_names_a_raw_file_that_belongs_to_another_bucket(s3: S3Client, tmp_path: Path) -> None:
    entry = save(tmp_path)
    (tmp_path / entry.path).unlink()

    with pytest.raises(FileNotFoundError, match=f"{entry.path} .*bucket it came from"):
        RemoteRaw(BUCKET, s3).pull(tmp_path)


def test_push_ignores_pulled_sidecars_without_their_raw_files(s3: S3Client, tmp_path: Path) -> None:
    save(tmp_path / "first")
    remote = RemoteRaw(BUCKET, s3)
    remote.push(tmp_path / "first")
    remote.pull_manifests(tmp_path / "second")

    assert remote.push(tmp_path / "second") == 0


def test_pull_manifests_brings_sidecars_only_and_only_once(s3: S3Client, tmp_path: Path) -> None:
    entry = save(tmp_path / "first")
    remote = RemoteRaw(BUCKET, s3)
    remote.push(tmp_path / "first")

    assert remote.pull_manifests(tmp_path / "second") == 1
    assert read_entries(tmp_path / "second", "kev") == [entry]
    assert not (tmp_path / "second" / entry.path).exists()
    assert remote.pull_manifests(tmp_path / "second") == 0


def test_pull_manifests_reads_past_one_page_of_the_listing(s3: S3Client, tmp_path: Path) -> None:
    entry = save(tmp_path / "first")
    for number in range(1001):
        copy = replace(entry, path=f"kev/2026-12-01/run-{number:04}/kev.json")
        key = f"raw/{copy.path}{MANIFEST_SUFFIX}"
        s3.put_object(Bucket=BUCKET, Key=key, Body=copy.to_json().encode())

    assert RemoteRaw(BUCKET, s3).pull_manifests(tmp_path / "second") == 1001
    assert len(list((tmp_path / "second").rglob(f"*{MANIFEST_SUFFIX}"))) == 1001


def test_an_interrupted_pull_of_sidecars_leaves_no_gap(
    s3: S3Client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The next local extraction continues from the newest sidecar on disk."""
    oldest = save(tmp_path / "first", run_id="run-3")
    for hours, run_id in ((1, "run-2"), (2, "run-1")):
        save(tmp_path / "first", run_id=run_id, known_at=WHEN + timedelta(hours=hours))
    remote = RemoteRaw(BUCKET, s3)
    remote.push(tmp_path / "first")
    written: list[int] = []

    def fsync(_: int) -> None:
        if written:
            raise OSError("disk full")
        written.append(1)

    with monkeypatch.context() as patch, pytest.raises(OSError, match="disk full"):
        patch.setattr(os, "fsync", fsync)
        remote.pull_manifests(tmp_path / "second")
    assert read_entries(tmp_path / "second", "kev") == [oldest]

    assert remote.pull_manifests(tmp_path / "second") == 2


def test_pull_brings_sidecars_and_missing_raw_files(s3: S3Client, tmp_path: Path) -> None:
    here = save(tmp_path / "second", b"here")
    first = save(tmp_path / "first", b"one", run_id="run-2")
    second = save(tmp_path / "first", b"two", run_id="run-3")
    remote = RemoteRaw(BUCKET, s3)
    remote.push(tmp_path / "first")
    remote.pull_manifests(tmp_path / "second")  # as an earlier command on AWS leaves it

    assert remote.pull(tmp_path / "second") == 2
    contents = [(tmp_path / "second" / e.path).read_bytes() for e in (here, first, second)]
    assert contents == [b"here", b"one", b"two"]
    assert remote.pull(tmp_path / "second") == 0


def test_pull_refuses_damaged_content_and_can_be_rerun(s3: S3Client, tmp_path: Path) -> None:
    entry = save(tmp_path / "first", b"raw")
    remote = RemoteRaw(BUCKET, s3)
    remote.push(tmp_path / "first")
    s3.put_object(Bucket=BUCKET, Key=f"raw/{entry.path}", Body=b"damaged")

    with pytest.raises(ValueError, match=f"{entry.path} does not match its recorded hash"):
        remote.pull(tmp_path / "second")
    target = tmp_path / "second" / entry.path
    assert [path.name for path in target.parent.iterdir()] == [f"kev.json{MANIFEST_SUFFIX}"]

    s3.put_object(Bucket=BUCKET, Key=f"raw/{entry.path}", Body=b"raw")
    assert remote.pull(tmp_path / "second") == 1
    assert target.read_bytes() == b"raw"


def test_fetch_downloads_a_missing_file_whole(s3: S3Client, tmp_path: Path) -> None:
    entry = save(tmp_path / "first", b"raw")
    remote = RemoteRaw(BUCKET, s3)
    remote.push(tmp_path / "first")

    remote.fetch(tmp_path / "second", entry)

    target = tmp_path / "second" / entry.path
    assert target.read_bytes() == b"raw"
    assert list(target.parent.iterdir()) == [target], "no partial file is left"


def test_a_download_is_on_disk_before_it_gets_its_name(
    s3: S3Client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entry = save(tmp_path / "first", b"raw")
    remote = RemoteRaw(BUCKET, s3)
    remote.push(tmp_path / "first")
    target = tmp_path / "second" / entry.path
    synced: list[tuple[int, bool]] = []

    def fsync(descriptor: int) -> None:
        synced.append((os.fstat(descriptor).st_size, target.exists()))

    monkeypatch.setattr(os, "fsync", fsync)
    remote.fetch(tmp_path / "second", entry)

    assert synced == [(3, False)], "the whole content, before the rename"


def test_fetch_leaves_a_file_that_is_already_there(s3: S3Client, tmp_path: Path) -> None:
    entry = save(tmp_path, b"raw")

    RemoteRaw(BUCKET, s3).fetch(tmp_path, entry)  # it is not in S3, so a download would fail

    assert (tmp_path / entry.path).read_bytes() == b"raw"
