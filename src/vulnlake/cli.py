"""Command line entry point."""

import argparse
from importlib.metadata import version


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="vulnlake",
        description="Which CVEs matter today, and what was known about them on a past date.",
    )
    parser.add_argument("--version", action="version", version=f"vulnlake {version('vulnlake')}")
    parser.parse_args()
    parser.error("no command given")
