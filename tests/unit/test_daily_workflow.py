"""The hosted run writes to the real lake, so what may start it and with which rights is fixed."""

import re
import subprocess
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.git_upstream import GitUpstream
from vulnlake.extract.git import SourceUnavailableError, fetch

WORKFLOW = Path(__file__).parents[2] / ".github" / "workflows" / "daily.yml"


@pytest.fixture(scope="module")
def workflow() -> dict[Any, Any]:
    loaded: dict[Any, Any] = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    return loaded


@pytest.fixture(scope="module")
def job(workflow: dict[Any, Any]) -> dict[str, Any]:
    (only,) = workflow["jobs"].values()
    found: dict[str, Any] = only
    return found


def step(job: dict[str, Any], action: str) -> dict[str, Any]:
    (found,) = [step for step in job["steps"] if step.get("uses", "").startswith(f"{action}@")]
    settings: dict[str, Any] = found["with"]
    return settings


def test_it_is_started_by_hand_only_and_on_main(
    workflow: dict[Any, Any], job: dict[str, Any]
) -> None:
    assert list(workflow[True]) == ["workflow_dispatch"]  # YAML reads the key `on` as true
    assert job["if"] == "github.ref == 'refs/heads/main'"


def test_one_run_at_a_time_and_none_is_cut_short(workflow: dict[Any, Any]) -> None:
    assert workflow["concurrency"] == {"group": "lake", "cancel-in-progress": False}


def test_permissions_are_the_least_that_work(workflow: dict[Any, Any], job: dict[str, Any]) -> None:
    assert workflow["permissions"] == {"id-token": "write", "contents": "read"}
    assert "permissions" not in job


def test_every_action_is_pinned_by_commit(job: dict[str, Any]) -> None:
    uses = [step["uses"] for step in job["steps"] if "uses" in step]
    assert uses
    assert all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", action) for action in uses)


def test_the_account_comes_from_repository_variables(job: dict[str, Any]) -> None:
    settings = step(job, "aws-actions/configure-aws-credentials")
    assert settings["role-to-assume"] == "${{ vars.AWS_ROLE_ARN }}"
    assert settings["aws-region"] == "${{ vars.AWS_REGION || 'us-east-1' }}"
    assert job["steps"][-2]["env"] == {"VULNLAKE_BUCKET": "${{ vars.VULNLAKE_BUCKET }}"}


def test_the_run_starts_right_after_sign_in_and_ends_before_its_credentials(
    job: dict[str, Any],
) -> None:
    before, run = job["steps"][-3:-1]  # only the cache is saved after it
    assert before["uses"].startswith("aws-actions/configure-aws-credentials@")
    assert run["run"] == "uv run vulnlake --lake aws daily"
    assert run["timeout-minutes"] * 60 < before["with"]["role-duration-seconds"] <= 3600
    assert job["timeout-minutes"] > run["timeout-minutes"]


def test_the_source_cache_is_kept_between_runs_even_failed_ones(job: dict[str, Any]) -> None:
    settings = step(job, "actions/cache/restore")
    last = job["steps"][-1]
    assert last["uses"].startswith("actions/cache/save@")
    assert last["if"] == "always()"
    assert last["with"] == {"path": settings["path"], "key": settings["key"]}
    assert settings["path"] == "data/cache"
    # A key is never overwritten, so each run saves its own and starts from the newest.
    assert "${{ github.run_id }}" in settings["key"]
    assert settings["key"].startswith(settings["restore-keys"])


def test_locks_left_by_a_killed_fetch_are_removed_from_the_restored_cache(
    job: dict[str, Any], tmp_path: Path
) -> None:
    names = [step.get("uses", "").split("@")[0] for step in job["steps"]]
    cleanup = job["steps"][names.index("actions/cache/restore") + 1]["run"]
    subprocess.run(["bash", "-ec", cleanup], cwd=tmp_path, check=True)  # the first run: no cache

    upstream = GitUpstream(tmp_path / "upstream")
    upstream.commit({"a": "1"}, "2026-06-14T00:00:00Z")
    clone = tmp_path / "data" / "cache" / "source.git"
    fetch(clone, upstream.url, since=date(2026, 6, 1))
    upstream.commit({"a": "2"}, "2026-06-15T00:00:00Z")
    locks = [clone / "refs" / "heads" / "upstream.lock", clone / "shallow.lock"]
    for lock in locks:
        lock.touch()
    with pytest.raises(SourceUnavailableError, match="lock"):
        fetch(clone, upstream.url)

    subprocess.run(["bash", "-ec", cleanup], cwd=tmp_path, check=True)

    assert not any(lock.exists() for lock in locks)
    fetch(clone, upstream.url)
