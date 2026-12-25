"""Run dbt with the frozen rules as variables, so SQL never repeats a threshold."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Literal

import yaml

from vulnlake import bod

RULES = Path("config/rules/v1.yml")

type Lake = Literal["local", "aws"]


class DbtError(Exception):
    """dbt failed. The message holds its output."""


def load_rules() -> dict[str, Any]:
    rules: dict[str, Any] = yaml.safe_load(RULES.read_text(encoding="utf-8"))
    return rules


def run(
    database: Path,
    *args: str,
    rules: dict[str, Any] | None = None,
    artifacts: Path | None = None,
    variables: dict[str, Any] | None = None,
    lake: Lake = "local",
) -> str:
    """Run from the repository root. Returns dbt's output.

    On `aws`, dbt runs on Athena and `database` is not used.
    """
    values = {"rules": rules or load_rules(), "bod": bod.load().as_variable()}
    values |= variables or {}
    command = [str(Path(sys.executable).with_name("dbt")), *args]
    command += ["--project-dir", "dbt", "--profiles-dir", "dbt", "--target", lake]
    command += ["--vars", json.dumps(values, default=str)]
    if artifacts:
        command += ["--target-path", str(artifacts / "target"), "--log-path", str(artifacts)]
    settings = {"VULNLAKE_DUCKDB": str(database)} if lake == "local" else {}
    result = subprocess.run(
        command,
        env=os.environ | settings,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        raise DbtError(result.stdout + result.stderr)
    return result.stdout


def warnings(output: str) -> list[tuple[str, int]]:
    """The tests that only warned, each with the number of rows it found."""
    found = re.findall(r" of \d+ WARN (\d+) (\S+)", output)
    return [(name, int(rows)) for rows, name in found]
