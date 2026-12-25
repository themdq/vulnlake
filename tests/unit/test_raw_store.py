import hashlib
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest

from vulnlake.manifest import ManifestEntry, Status, current_entries, read_entries
from vulnlake.raw_store import RawStore, new_run_id, whole_file

KNOWN_AT = datetime(2026, 12, 23, 19, 50, 11, tzinfo=UTC)
FETCHED_AT = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)


def save(
    store: RawStore,
    run_id: str,
    content: bytes = b"{}",
    fetched_at: datetime = FETCHED_AT,
    known_at: datetime = KNOWN_AT,
    status: Status = "ok",
    filename: str = "2907ab2.json",
) -> ManifestEntry:
    return store.save(
        source="kev",
        source_version="2907ab2",
        source_date=date(2026, 12, 23),
        run_id=run_id,
        filename=filename,
        content=content,
        known_at=known_at,
        fetched_at=fetched_at,
        status=status,
    )


def test_saved_file_has_the_planned_path_and_a_matching_hash(tmp_path: Path) -> None:
    entry = save(RawStore(tmp_path), "run-1", b'{"count": 1}')

    assert entry.path == "kev/2026-12-23/run-1/2907ab2.json"
    content = (tmp_path / entry.path).read_bytes()
    assert content == b'{"count": 1}'
    assert entry.sha256 == hashlib.sha256(content).hexdigest()


def test_saving_the_same_file_twice_in_one_run_is_refused(tmp_path: Path) -> None:
    store = RawStore(tmp_path)
    entry = save(store, "run-1", b"first")

    with pytest.raises(FileExistsError):
        save(store, "run-1", b"second")

    assert (tmp_path / entry.path).read_bytes() == b"first"


def test_rerun_keeps_both_files_and_marks_the_latest_current(tmp_path: Path) -> None:
    store = RawStore(tmp_path)
    save(store, "run-1", b"old")
    newer = save(store, "run-2", b"new", fetched_at=FETCHED_AT + timedelta(hours=1))

    assert len(read_entries(tmp_path, "kev")) == 2
    assert current_entries(tmp_path, "kev") == {"2907ab2": newer}


def test_quarantined_rerun_does_not_replace_a_good_file(tmp_path: Path) -> None:
    store = RawStore(tmp_path)
    good = save(store, "run-1")
    save(store, "run-2", b"{", fetched_at=FETCHED_AT + timedelta(hours=1), status="quarantined")

    assert current_entries(tmp_path, "kev") == {"2907ab2": good}


def test_file_without_a_manifest_entry_is_ignored(tmp_path: Path) -> None:
    entry = save(RawStore(tmp_path), "run-1")
    (tmp_path / entry.path).with_name("interrupted.json").write_bytes(b"{")

    assert read_entries(tmp_path, "kev") == [entry]


def test_failed_write_leaves_nothing_behind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def disk_full(_fd: int) -> None:
        raise OSError("disk full")

    monkeypatch.setattr("os.fsync", disk_full)
    with pytest.raises(OSError, match="disk full"):
        save(RawStore(tmp_path), "run-1")

    assert [p for p in tmp_path.rglob("*") if p.is_file()] == []


def test_whole_file_can_replace_an_earlier_one(tmp_path: Path) -> None:
    target = tmp_path / "file"
    target.write_bytes(b"old")

    with whole_file(target, replace=True) as file:
        file.write(b"new")
        assert target.read_bytes() == b"old"

    assert list(tmp_path.iterdir()) == [target]
    assert target.read_bytes() == b"new"


@pytest.mark.parametrize("replace", [False, True])
def test_whole_file_does_nothing_if_the_caller_fails(tmp_path: Path, replace: bool) -> None:
    with (
        pytest.raises(ValueError, match="bad content"),
        whole_file(tmp_path / "file", replace=replace) as file,
    ):
        file.write(b"half")
        raise ValueError("bad content")

    assert list(tmp_path.iterdir()) == []


def test_naive_timestamps_are_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="timezone"):
        save(RawStore(tmp_path), "run-1", known_at=KNOWN_AT.replace(tzinfo=None))


@pytest.mark.parametrize("filename", ["../escape.json", "/abs.json", "", ".."])
def test_filename_cannot_leave_the_run_folder(tmp_path: Path, filename: str) -> None:
    with pytest.raises(ValueError, match="path part"):
        save(RawStore(tmp_path), "run-1", filename=filename)


def test_run_ids_are_unique_and_sort_by_time() -> None:
    ids = [new_run_id() for _ in range(100)]

    assert len(set(ids)) == 100
    assert ids == sorted(ids)
