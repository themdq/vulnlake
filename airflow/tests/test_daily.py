"""Runs the real DAG with a stand-in for the vulnlake command."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

DAGS = Path(__file__).parents[1] / "dags"
STEPS = ["extract kev", "extract cve", "extract osv", "extract epss", "load", "build"]
RUN = """
import sys
sys.path.insert(0, sys.argv[1])
from vulnlake_daily import dag
for task in dag.tasks:
    task.retries = 0
print("STATE", dag.test().state)
"""


def run_dag(
    tmp_path: Path, failing: str = "none", settings: dict[str, str] | None = None
) -> tuple[str, list[str]]:
    """The run's final state, and the commands that ran."""
    log = tmp_path / "commands.log"
    command = tmp_path / "vulnlake"
    command.write_text(f'#!/bin/sh\necho "$*" >> "{log}"\n[ "$*" != "{failing}" ]\n')
    command.chmod(0o755)
    inherited = {name: value for name, value in os.environ.items() if name != "VULNLAKE_LAKE"}
    env = inherited | {
        "AIRFLOW_HOME": str(tmp_path),
        "AIRFLOW__CORE__LOAD_EXAMPLES": "false",
        "AIRFLOW__CORE__DAGS_FOLDER": str(DAGS),
        "VULNLAKE_COMMAND": str(command),
    }
    env |= settings or {}
    airflow = str(Path(sys.executable).with_name("airflow"))
    subprocess.run([airflow, "db", "migrate"], env=env, check=True, capture_output=True)
    result = subprocess.run(
        [sys.executable, "-c", RUN, str(DAGS)], env=env, capture_output=True, text=True, check=False
    )
    states = [line.split()[-1] for line in result.stdout.splitlines() if line.startswith("STATE")]
    assert states, result.stdout + result.stderr
    return states[0], log.read_text().splitlines()


def test_every_step_runs_in_order(tmp_path: Path) -> None:
    state, commands = run_dag(tmp_path)
    assert state == "success"
    assert sorted(commands[:4]) == sorted(STEPS[:4])
    assert commands[4:] == ["load", "build"]


def test_on_aws_every_command_gets_the_lake_option(tmp_path: Path) -> None:
    state, commands = run_dag(tmp_path, settings={"VULNLAKE_LAKE": "aws"})
    assert state == "success"
    assert sorted(commands[:4]) == sorted(f"--lake aws {step}" for step in STEPS[:4])
    assert commands[4:] == ["--lake aws load", "--lake aws build"]


def test_an_unknown_lake_is_refused(tmp_path: Path) -> None:
    with pytest.raises(AssertionError, match="VULNLAKE_LAKE"):
        run_dag(tmp_path, settings={"VULNLAKE_LAKE": "AWS"})


@pytest.mark.parametrize("failing", ["extract epss", "extract osv"])
def test_a_failed_source_does_not_block_the_rest_but_fails_the_run(
    tmp_path: Path, failing: str
) -> None:
    state, commands = run_dag(tmp_path, failing)
    assert commands[-2:] == ["load", "build"]
    assert state == "failed"


def test_nothing_is_built_on_a_failed_load(tmp_path: Path) -> None:
    """The load may be partial, and its results would look like today's."""
    state, commands = run_dag(tmp_path, "load")
    assert (state, commands[-1]) == ("failed", "load")


def test_a_failed_build_fails_the_run(tmp_path: Path) -> None:
    state, commands = run_dag(tmp_path, "build")
    assert (state, commands[-1]) == ("failed", "build")
