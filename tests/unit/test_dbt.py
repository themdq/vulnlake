"""How dbt is started for each lake, and what it would then read and write. No AWS."""

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from tests.aws import fake_credentials
from vulnlake import dbt


@pytest.fixture(autouse=True)
def settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake_credentials(monkeypatch, tmp_path)
    monkeypatch.setenv("VULNLAKE_BUCKET", "some-bucket")
    monkeypatch.delenv("VULNLAKE_SCHEMA_PREFIX", raising=False)
    monkeypatch.delenv("VULNLAKE_DUCKDB", raising=False)
    monkeypatch.delenv("VULNLAKE_DUCKDB_MEMORY", raising=False)


@pytest.mark.parametrize("name", ["DBT_TARGET_PATH", "DBT_LOG_PATH"])
def test_dbt_writes_outside_the_repository_during_tests(name: str) -> None:
    assert not Path(os.environ[name]).is_relative_to(Path.cwd())


@pytest.mark.parametrize(("lake", "database"), [("local", "x.duckdb"), ("aws", None)])
def test_the_lake_selects_the_target(
    lake: Any, database: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[list[str], dict[str, str]]] = []

    def fake_run(command: list[str], **options: Any) -> subprocess.CompletedProcess[str]:
        calls.append((command, options["env"]))
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    dbt.run(Path("x.duckdb"), "build", lake=lake)

    ((command, environment),) = calls
    assert command[command.index("--target") + 1] == lake
    assert environment.get("VULNLAKE_DUCKDB") == database


def manifest(lake: Any, folder: Path) -> dict[str, Any]:
    dbt.run(folder / "lake.duckdb", "parse", lake=lake, artifacts=folder)
    content: dict[str, Any] = json.loads((folder / "target" / "manifest.json").read_text("utf-8"))
    return content


@pytest.mark.parametrize("prefix", ["", "dev_0123abcd_"])
@pytest.mark.parametrize(("lake", "table_type"), [("local", None), ("aws", "iceberg")])
def test_schemas_and_table_type(
    lake: str, table_type: str | None, prefix: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if prefix:
        monkeypatch.setenv("VULNLAKE_SCHEMA_PREFIX", prefix)

    parsed = manifest(lake, tmp_path)

    models = [node for node in parsed["nodes"].values() if node["resource_type"] == "model"]
    assert {node["schema"] for node in models} == {f"{prefix}silver", f"{prefix}gold"}
    sources = {source["schema"] for source in parsed["sources"].values()}
    assert sources == {f"{prefix}bronze", f"{prefix}ops"}
    tables = [node for node in models if node["config"]["materialized"] == "table"]
    assert {node["config"].get("table_type") for node in tables} == {table_type}


@pytest.mark.parametrize("prefix", ["", "dev_0123abcd_"])
def test_aws_profile(prefix: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if prefix:
        monkeypatch.setenv("VULNLAKE_SCHEMA_PREFIX", prefix)
    names = ("type", "work_group", "s3_data_dir", "s3_data_naming", "schema", "threads")
    inline = " ".join(f"{name}={{{{ target.{name} }}}}" for name in names)

    output = dbt.run(
        tmp_path / "lake.duckdb",
        *("--quiet", "compile", "--no-populate-cache", "--inline", inline),
        lake="aws",
        artifacts=tmp_path,
    )

    assert dict(pair.split("=") for pair in output.split()) == {
        "type": "athena",
        "work_group": "vulnlake",
        "s3_data_dir": f"s3://some-bucket/warehouse/{prefix}dbt/",
        "s3_data_naming": "schema_table_unique",
        "schema": f"{prefix}silver",
        "threads": "4",
    }


@pytest.mark.parametrize(("setting", "limit"), [(None, "1.3 GiB"), ("300MB", "286.1 MiB")])
def test_duckdb_has_a_memory_limit(
    setting: str | None, limit: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if setting:
        monkeypatch.setenv("VULNLAKE_DUCKDB_MEMORY", setting)
    query = "select current_setting('memory_limit') as memory_limit"

    output = dbt.run(
        tmp_path / "lake.duckdb", "--quiet", "show", "--inline", query, "--output", "json"
    )

    assert json.loads(output[output.index("{") :])["show"] == [{"memory_limit": limit}]


def test_warnings_are_the_tests_that_warned_and_their_row_counts() -> None:
    output = """\
15:30:01  1 of 3 START test one_key_is_unique ............ [RUN]
15:30:01  1 of 3 PASS one_key_is_unique .................. [PASS in 0.02s]
15:30:01  2 of 3 WARN 12 days_all_have_scores ............ [WARN 12 in 0.02s]
15:30:02  Warning in test days_all_have_scores (tests/days_all_have_scores.sql)
15:30:02  Done. PASS=2 WARN=1 ERROR=0 SKIP=0 NO-OP=0 TOTAL=3
"""
    assert dbt.warnings(output) == [("days_all_have_scores", 12)]
