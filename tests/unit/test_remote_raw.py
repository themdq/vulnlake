"""Raw files in S3, faked with moto."""

import os
import time
from collections.abc import Iterator
from datetime import UTC, datetime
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


def save(root: Path, content: bytes = b"{}", run_id: str = "run-1") -> ManifestEntry:
    return RawStore(root).save(
        source="kev",
        source_version=run_id,
        source_date=WHEN.date(),
        run_id=run_id,
        filename="kev.json",
        content=content,
        known_at=WHEN,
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


def test_push_skips_a_sidecar_without_its_raw_file(s3: S3Client, tmp_path: Path) -> None:
    entry = save(tmp_path)
    (tmp_path / entry.path).unlink()

    assert RemoteRaw(BUCKET, s3).push(tmp_path) == 0
    assert keys(s3) == []


def test_pull_manifests_brings_sidecars_only_and_only_once(s3: S3Client, tmp_path: Path) -> None:
    entry = save(tmp_path / "first")
    remote = RemoteRaw(BUCKET, s3)
    remote.push(tmp_path / "first")

    assert remote.pull_manifests(tmp_path / "second") == 1
    assert read_entries(tmp_path / "second", "kev") == [entry]
    assert not (tmp_path / "second" / entry.path).exists()
    assert remote.pull_manifests(tmp_path / "second") == 0


def test_pull_manifests_reads_past_one_page_of_the_listing(s3: S3Client, tmp_path: Path) -> None:
    for number in range(1001):
        key = f"raw/kev/2026-12-01/run-{number:04}/kev.json{MANIFEST_SUFFIX}"
        s3.put_object(Bucket=BUCKET, Key=key, Body=b"{}")

    assert RemoteRaw(BUCKET, s3).pull_manifests(tmp_path) == 1001
    assert len(list(tmp_path.rglob(f"*{MANIFEST_SUFFIX}"))) == 1001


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
