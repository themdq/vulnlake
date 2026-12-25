"""The raw files in S3, under the same relative paths. An object is never replaced.

A raw file is uploaded before its manifest sidecar, so a sidecar in S3 means that both
are there. The sidecars of one source are uploaded and downloaded oldest first, because an
extractor continues from the newest one it sees: a gap before it would never be filled.
Several processes on one machine may pull and push at the same time.
"""

import hashlib
import os
import time
import uuid
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

import boto3
from botocore.exceptions import ClientError

from vulnlake.manifest import MANIFEST_SUFFIX, ManifestEntry

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client

_PREFIX = "raw/"
_WORKERS = 8
_ATTEMPTS = 5
_FIRST_PAUSE = 0.5  # seconds, doubled after each clash
_CHUNK = 1 << 20


class RemoteConflictError(Exception):
    """S3 already holds different content under this key."""


class RemoteRaw:
    def __init__(self, bucket: str, client: S3Client | None = None) -> None:
        self._bucket = bucket
        self._client = client or boto3.client("s3")

    def pull_manifests(self, raw_root: Path) -> int:
        """Download every manifest sidecar that is not on disk. Returns how many."""
        missing = [path for path in self._sidecars() if not (raw_root / path).exists()]
        with ThreadPoolExecutor(_WORKERS) as pool:
            contents = list(pool.map(self._read, missing))
        sidecars = [
            (ManifestEntry.from_json(content.decode()), path, content)
            for path, content in zip(missing, contents, strict=True)
        ]
        for _, path, content in sorted(sidecars, key=lambda sidecar: _age(sidecar[0])):
            _write(raw_root / path, [content])
        return len(missing)

    def pull(self, raw_root: Path) -> int:
        """Download every sidecar and raw file that is not on disk. Returns how many raw files."""
        self.pull_manifests(raw_root)
        missing = [
            entry
            for sidecar in raw_root.rglob(f"*{MANIFEST_SUFFIX}")
            if not _raw_file(sidecar).exists()
            for entry in [ManifestEntry.from_json(sidecar.read_text(encoding="utf-8"))]
        ]
        with ThreadPoolExecutor(_WORKERS) as pool:
            list(pool.map(lambda entry: self.fetch(raw_root, entry), missing))
        return len(missing)

    def push(self, raw_root: Path) -> int:
        """Upload every raw file whose sidecar is not in S3 yet. Returns how many.

        A source stops at its first failure, and the other sources finish.
        """
        # Listed before S3, so that a sidecar that another process pulls now is not in between.
        local = list(raw_root.rglob(f"*{MANIFEST_SUFFIX}"))
        remote = self._sidecars()
        pending: dict[str, list[tuple[ManifestEntry, Path]]] = {}
        for sidecar in local:
            if sidecar.relative_to(raw_root).as_posix() not in remote:
                entry = ManifestEntry.from_json(sidecar.read_text(encoding="utf-8"))
                pending.setdefault(entry.source, []).append((entry, sidecar))

        def upload_raw(entry: ManifestEntry, sidecar: Path) -> None:
            raw = _raw_file(sidecar)
            if not raw.exists():
                raise self._nowhere(entry)
            # Checked first: what is in S3 can never be replaced.
            if _sha256(raw) != entry.sha256:
                raise ValueError(f"{entry.path} does not match its recorded hash")
            self._upload(raw_root, raw)

        uploaded = 0
        failures: list[Exception] = []
        with ThreadPoolExecutor(_WORKERS) as pool:
            sources = [
                [
                    (pool.submit(upload_raw, entry, sidecar), sidecar)
                    for entry, sidecar in sorted(files, key=lambda file: _age(file[0]))
                ]
                for _, files in sorted(pending.items())
            ]
            try:
                for files in sources:
                    try:
                        for raw_uploaded, sidecar in files:
                            raw_uploaded.result()
                            uploaded += self._upload(raw_root, sidecar)
                    except Exception as error:
                        failures.append(error)
            finally:
                pool.shutdown(cancel_futures=True)
        if len(failures) == 1:
            raise failures[0]
        if failures:
            raise ExceptionGroup("several sources were not pushed", failures)
        return uploaded

    def fetch(self, raw_root: Path, entry: ManifestEntry) -> None:
        """Download one raw file if it is missing here."""
        target = raw_root / entry.path
        if not target.exists():
            try:
                found = self._client.get_object(Bucket=self._bucket, Key=_PREFIX + entry.path)
            except ClientError as error:
                if error.response["Error"]["Code"] != "NoSuchKey":
                    raise
                raise self._nowhere(entry) from error
            _write(target, found["Body"].iter_chunks(_CHUNK), entry)

    def _nowhere(self, entry: ManifestEntry) -> FileNotFoundError:
        return FileNotFoundError(
            f"{entry.path} is neither here nor in s3://{self._bucket}, only its manifest is here. "
            "Set VULNLAKE_BUCKET to the bucket it came from, and get it with: "
            "uv run vulnlake --lake aws pull"
        )

    def _sidecars(self) -> set[str]:
        """Paths of the manifest sidecars in S3, relative to the raw root."""
        pages = self._client.get_paginator("list_objects_v2").paginate(
            Bucket=self._bucket, Prefix=_PREFIX
        )
        return {
            found["Key"].removeprefix(_PREFIX)
            for page in pages
            for found in page.get("Contents", [])
            if found["Key"].endswith(MANIFEST_SUFFIX)
        }

    def _read(self, path: str) -> bytes:
        return self._client.get_object(Bucket=self._bucket, Key=_PREFIX + path)["Body"].read()

    def _upload(self, raw_root: Path, path: Path) -> bool:
        """True if uploaded, False if S3 already has the same content."""
        key = _PREFIX + path.relative_to(raw_root).as_posix()
        attempt = 1
        while True:
            try:
                with path.open("rb") as body:
                    self._client.put_object(
                        Bucket=self._bucket, Key=key, Body=body, IfNoneMatch="*"
                    )
                return True
            except ClientError as error:
                code = error.response["Error"]["Code"]
                if code == "PreconditionFailed":
                    break
                # S3 answers this while another write of the same key is in progress.
                if code != "ConditionalRequestConflict" or attempt == _ATTEMPTS:
                    raise
                time.sleep(_FIRST_PAUSE * 2 ** (attempt - 1))
                attempt += 1

        digest = hashlib.sha256()
        for chunk in self._client.get_object(Bucket=self._bucket, Key=key)["Body"].iter_chunks(
            _CHUNK
        ):
            digest.update(chunk)
        if digest.hexdigest() != _sha256(path):
            raise RemoteConflictError(f"s3://{self._bucket}/{key} has different content")
        return False


def _age(entry: ManifestEntry) -> tuple[datetime, str, str]:
    """Sorts the entries of a source oldest first."""
    return entry.known_at, entry.run_id, entry.path


def _raw_file(sidecar: Path) -> Path:
    return sidecar.with_name(sidecar.name.removesuffix(MANIFEST_SUFFIX))


def _write(target: Path, chunks: Iterable[bytes], entry: ManifestEntry | None = None) -> None:
    """Write the whole file or nothing. With an entry, the content must match its hash."""
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(f".{target.name}.{uuid.uuid4().hex}.partial")
    digest = hashlib.sha256()
    try:
        with partial.open("xb") as file:
            for chunk in chunks:
                file.write(chunk)
                digest.update(chunk)
            file.flush()
            os.fsync(file.fileno())
        if entry and digest.hexdigest() != entry.sha256:
            raise ValueError(f"{entry.path} does not match its recorded hash")
        partial.replace(target)
    finally:
        partial.unlink(missing_ok=True)


def _sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()
