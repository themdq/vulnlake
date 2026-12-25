"""Settings for every test."""

import os
from collections.abc import Iterator

import pytest


def pytest_configure() -> None:
    """A prefix left in the caller's shell must not change any test, or any fixture."""
    os.environ.pop("VULNLAKE_SCHEMA_PREFIX", None)


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    """Skip before any fixture runs, because the fixtures are what writes to AWS."""
    if item.get_closest_marker("athena") and not os.environ.get("VULNLAKE_TEST_BUCKET"):
        pytest.skip("needs real AWS: set VULNLAKE_TEST_BUCKET")


@pytest.fixture(scope="session", autouse=True)
def dbt_folders(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    """Keep dbt out of the shared dbt/target and dbt/logs, where a real run may be writing.

    For the session, so that it comes before module fixtures and dbt reuses its parsed project.
    Each pytest-xdist worker is a session of its own.
    """
    folder = tmp_path_factory.mktemp("dbt")
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("DBT_TARGET_PATH", str(folder / "target"))
        patch.setenv("DBT_LOG_PATH", str(folder / "logs"))
        yield
