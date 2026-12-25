"""The daily run, one task per vulnlake command.

Each command catches up on whatever was missed, so Airflow never backfills. All logic and
state live in the project. Airflow only decides when to run, what to retry and what failed.
"""

import os
import shlex
from datetime import UTC, datetime, timedelta
from pathlib import Path

from airflow.providers.standard.operators.bash import BashOperator
from airflow.providers.standard.operators.empty import EmptyOperator
from airflow.sdk import DAG

PROJECT = Path(__file__).resolve().parents[2]
# The project has its own environment, separate from Airflow's.
COMMAND = os.environ.get("VULNLAKE_COMMAND", str(PROJECT / ".venv" / "bin" / "vulnlake"))
LAKE = os.environ.get("VULNLAKE_LAKE", "local")
if LAKE not in ("local", "aws"):  # a typo must not quietly run on the wrong lake
    raise ValueError(f"VULNLAKE_LAKE must be local or aws, not {LAKE!r}")
OPTIONS = "--lake aws " if LAKE == "aws" else ""


def step(arguments: str, **options: object) -> BashOperator:
    return BashOperator(
        task_id=arguments.replace(" ", "_"),
        bash_command=f"{shlex.quote(COMMAND)} {OPTIONS}{arguments}",
        cwd=str(PROJECT),
        **options,
    )


with DAG(
    dag_id="vulnlake_daily",
    description="Fetch KEV, CVE List, OSV and EPSS, then load and build",
    schedule="30 15 * * *",  # EPSS is published before this, and KEV on US working days
    start_date=datetime(2026, 12, 1, tzinfo=UTC),  # a run before this has no tasks, yet succeeds
    catchup=False,
    max_active_runs=1,  # either lake allows one writer at a time
    default_args={
        "retries": 2,
        "retry_delay": timedelta(minutes=10),
        "execution_timeout": timedelta(hours=1),
    },
    tags=["vulnlake"],
) as dag:
    sources = [step(f"extract {source}") for source in ("kev", "cve", "osv", "epss")]
    # One missing source should not hold back the others.
    load = step("load", trigger_rule="all_done")
    # Not after a failed load: results from a partial one would look like today's.
    build = step("build")
    # Without this last task, a failed source would be hidden by a successful build.
    finished = EmptyOperator(task_id="all_sources_ok")

    sources >> load >> build >> finished
    sources >> finished
