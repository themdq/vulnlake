"""The raw files in S3, under the same relative paths. An object is never replaced.

A raw file is uploaded before its manifest sidecar, so a sidecar in S3 means that both
are there. Several processes on one machine may pull and push at the same time.
"""

import hashlib
import os
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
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
            list(pool.map(lambda path: self._download(raw_root, path), missing))
        return len(missing)

    def push(self, raw_root: Path) -> int:
        """Upload every raw file whose sidecar is not in S3 yet. Returns how many."""
        remote = self._sidecars()
        pending = []
        for sidecar in sorted(raw_root.rglob(f"*{MANIFEST_SUFFIX}")):
            raw = sidecar.with_name(sidecar.name.removesuffix(MANIFEST_SUFFIX))
            # A pulled sidecar has no raw file next to it, and is in S3 already.
            if sidecar.relative_to(raw_root).as_posix() not in remote and raw.exists():
                pending.append((raw, sidecar))

        def upload(files: tuple[Path, Path]) -> bool:
            raw, sidecar = files
            # Checked first: what is in S3 can never be replaced.
            entry = ManifestEntry.from_json(sidecar.read_text(encoding="utf-8"))
            if _sha256(raw) != entry.sha256:
                raise ValueError(f"{entry.path} does not match its recorded hash")
            self._upload(raw_root, raw)
            return self._upload(raw_root, sidecar)  # last: it marks the file as pushed

        with ThreadPoolExecutor(_WORKERS) as pool:
            return sum(pool.map(upload, pending))

    def fetch(self, raw_root: Path, entry: ManifestEntry) -> None:
        """Download one raw file if it is missing here."""
        if not (raw_root / entry.path).exists():
            self._download(raw_root, entry.path)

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

    def _download(self, raw_root: Path, path: str) -> None:
        """Write the whole file or nothing."""
        target = raw_root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        partial = target.with_name(f".{target.name}.{uuid.uuid4().hex}.partial")
        body = self._client.get_object(Bucket=self._bucket, Key=_PREFIX + path)["Body"]
        try:
            with partial.open("xb") as file:
                for chunk in body.iter_chunks(_CHUNK):
                    file.write(chunk)
                file.flush()
                os.fsync(file.fileno())
            partial.replace(target)
        finally:
            partial.unlink(missing_ok=True)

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


def _sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()
