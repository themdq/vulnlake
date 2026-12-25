"""The same models on real Athena, checked by the same tests as on DuckDB.

Run it with AWS credentials and VULNLAKE_TEST_BUCKET, the bucket from infra/. Each lake gets
its own databases and S3 folders, whose names start with `dev_<8 hex>_`, and removes them.
"""

import json
import os
import re
import secrets
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path

import boto3
import duckdb
import pyarrow as pa
import pytest
from moto import mock_aws

from tests.aws import BUCKET, REGION, fake_credentials
from tests.integration import test_backtest, test_worklist
from vulnlake import cli, dbt
from vulnlake.lake import tables
from vulnlake.lake.catalog import glue_catalog, local_catalog
from vulnlake.lake.tables import TableDefinition

DATABASES = ("ops", "bronze", "silver", "gold")


@dataclass(frozen=True)
class AthenaLake:
    bucket: str
    prefix: str
    folder: Path

    def region(self) -> str:
        return os.environ.get("AWS_REGION") or REGION

    @contextmanager
    def selected(self) -> Iterator[None]:
        with pytest.MonkeyPatch.context() as patch:
            patch.setenv("VULNLAKE_BUCKET", self.bucket)
            patch.setenv("VULNLAKE_SCHEMA_PREFIX", self.prefix)
            yield

    def create(self) -> None:
        """The databases, as infra/ makes them."""
        glue = boto3.client("glue", region_name=self.region())
        for name in DATABASES:
            database = f"{self.prefix}{name}"
            location = f"s3://{self.bucket}/warehouse/{database}"
            glue.create_database(DatabaseInput={"Name": database, "LocationUri": location})

    def load(self, bronze: Iterable[tuple[TableDefinition, pa.Table]]) -> None:
        with glue_catalog(self.bucket, self.region()) as catalog:
            for definition, rows in bronze:
                name = f"{self.prefix}{definition.name}"
                replace(definition, name=name).ensure(catalog).append(rows)

    def dbt(self, *args: str) -> str:
        with self.selected():
            return dbt.run(self.folder / "unused", *args, lake="aws", artifacts=self.folder)

    def copy_gold(self) -> Path:
        """What Athena wrote, in a DuckDB file that the DuckDB tests can read."""
        target = self.folder / f"{secrets.token_hex(4)}.duckdb"
        gold = f"{self.prefix}gold"
        with (
            glue_catalog(self.bucket, self.region()) as catalog,
            duckdb.connect(str(target)) as connection,
        ):
            connection.execute("create schema gold")
            for _, name in catalog.list_tables(gold):
                connection.register("rows", catalog.load_table((gold, name)).scan().to_arrow())
                connection.execute(f"create table gold.{name} as select * from rows")
        return target

    def remove(self) -> None:
        """Delete everything with this prefix, and nothing else."""
        if not re.fullmatch(r"dev_[0-9a-f]{8}_", self.prefix):
            raise ValueError(f"not a test prefix: {self.prefix!r}")
        try:
            glue = boto3.client("glue", region_name=self.region())
            for page in glue.get_paginator("get_databases").paginate():
                for name in (database["Name"] for database in page["DatabaseList"]):
                    if name.startswith(self.prefix):
                        for found in glue.get_paginator("get_tables").paginate(DatabaseName=name):
                            for table in found["TableList"]:
                                glue.delete_table(DatabaseName=name, Name=table["Name"])
                        glue.delete_database(Name=name)
        finally:
            # Every version, because the bucket keeps old ones.
            bucket = boto3.resource("s3", region_name=self.region()).Bucket(self.bucket)
            bucket.object_versions.filter(Prefix=f"warehouse/{self.prefix}").delete()


@contextmanager
def athena_lake(folder: Path) -> Iterator[AthenaLake]:
    lake = AthenaLake(os.environ["VULNLAKE_TEST_BUCKET"], f"dev_{secrets.token_hex(4)}_", folder)
    try:
        lake.create()
        yield lake
    finally:
        lake.remove()


@pytest.fixture(scope="module")
def backtest_lake(tmp_path_factory: pytest.TempPathFactory) -> Iterator[AthenaLake]:
    with athena_lake(tmp_path_factory.mktemp("athena-backtest")) as lake:
        lake.load(test_backtest.bronze())
        # A data test compares KEV with dim_cve, which the backtest itself does not read.
        lake.dbt("build", *test_backtest.MODELS, "dim_cve")
        yield lake


@pytest.fixture(scope="module")
def worklist_lake(tmp_path_factory: pytest.TempPathFactory) -> Iterator[AthenaLake]:
    folder = tmp_path_factory.mktemp("athena-worklist")
    test_worklist.load_bronze(folder)
    with local_catalog(folder) as catalog:
        bronze = [
            (definition, catalog.load_table(definition.name).scan().to_arrow())
            for definition in vars(tables).values()
            if isinstance(definition, TableDefinition)
        ]
    with athena_lake(folder) as lake:
        lake.load(bronze)
        lake.dbt("build", *test_worklist.WITHOUT_BACKTEST)
        yield lake


@pytest.mark.athena
def test_backtest_agrees_with_duckdb(backtest_lake: AthenaLake) -> None:
    gold = backtest_lake.copy_gold()

    test_backtest.test_every_hand_worked_case_gets_the_expected_tier_and_outcome(gold)
    for rule, caught in test_backtest.BASELINES:
        test_backtest.test_baselines_catch_only_what_their_one_source_shows(gold, rule, caught)
    test_backtest.test_workload_counts_published_cves_not_yet_in_kev(gold)
    test_backtest.test_listed_cves_leave_the_workload_and_removed_ones_return(gold)


@pytest.mark.athena
def test_as_of_command_agrees_with_duckdb(
    backtest_lake: AthenaLake, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    local = test_backtest.build_lake(tmp_path / "local").parent
    for day, exploitation in test_backtest.SSVC_AS_OF:
        question = ("as-of", day, "CVE-1-6")
        with backtest_lake.selected():
            cli.main(["--lake", "aws", *question])
        (row,) = json.loads(capsys.readouterr().out)
        cli.main(["--data-dir", str(local), *question])

        assert row["ssvc_exploitation"] == exploitation
        assert [row] == json.loads(capsys.readouterr().out)


def check_worklist(lake: AthenaLake) -> None:
    gold = lake.copy_gold()
    test_worklist.test_deadlines_on_the_first_day(gold)
    test_worklist.test_a_later_kev_listing_tightens_the_deadline_but_not_the_clock(gold)
    test_worklist.test_signal_says_why(gold)


@pytest.mark.athena
def test_deadlines_agree_with_duckdb_and_survive_a_rebuild(worklist_lake: AthenaLake) -> None:
    check_worklist(worklist_lake)

    # The second build takes another path: it swaps the new tables in for the old ones.
    worklist_lake.dbt("build", *test_worklist.WITHOUT_BACKTEST)

    check_worklist(worklist_lake)


def test_cleaning_up_touches_only_its_own_prefix(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """On a fake AWS, so it always runs."""
    fake_credentials(monkeypatch, tmp_path)
    with mock_aws():
        glue, s3 = boto3.client("glue"), boto3.client("s3")
        s3.create_bucket(Bucket=BUCKET)
        s3.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
        mine, other = (AthenaLake(BUCKET, f"dev_{n}1234567_", tmp_path) for n in (0, 1))
        for lake in (mine, other):
            lake.create()
            glue.create_table(DatabaseName=f"{lake.prefix}gold", TableInput={"Name": "t"})
            for _ in range(2):
                s3.put_object(Bucket=BUCKET, Key=f"warehouse/{lake.prefix}dbt/f", Body=b"x")
        glue.create_database(DatabaseInput={"Name": "gold"})
        s3.put_object(Bucket=BUCKET, Key="raw/f", Body=b"x")

        mine.remove()

        databases = {database["Name"] for database in glue.get_databases()["DatabaseList"]}
        assert databases == {"gold", *(f"{other.prefix}{name}" for name in DATABASES)}
        versions = s3.list_object_versions(Bucket=BUCKET)
        assert "DeleteMarkers" not in versions
        assert [version["Key"] for version in versions["Versions"]] == [
            "raw/f",
            *[f"warehouse/{other.prefix}dbt/f"] * 2,
        ]
        with pytest.raises(ValueError, match="not a test prefix"):
            replace(mine, prefix="").remove()
