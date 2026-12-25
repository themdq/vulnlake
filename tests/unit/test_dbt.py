"""How dbt is started for each lake, and what it would then read and write. No AWS."""

import json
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
