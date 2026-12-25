"""Settings for every test."""

import os

import pytest


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    """Skip before any fixture runs, because the fixtures are what writes to AWS."""
    if item.get_closest_marker("athena") and not os.environ.get("VULNLAKE_TEST_BUCKET"):
        pytest.skip("needs real AWS: set VULNLAKE_TEST_BUCKET")
