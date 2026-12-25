"""Command line entry point."""

import argparse
import json
import logging
import os
import re
import sys
from collections.abc import Sequence
from datetime import UTC, date, datetime, timedelta
from functools import partial
from importlib.metadata import version
from pathlib import Path
from typing import TYPE_CHECKING

from pyiceberg.exceptions import CommitFailedException

from vulnlake import backtest, compare, dbt, extract_parquet, http, source_check, worklist
from vulnlake.extract import cve, epss, inventory, kev, osv
from vulnlake.lake.catalog import glue_catalog, local_catalog
from vulnlake.lake.duckdb_views import refresh_views
from vulnlake.lake.load import INVENTORY, OSV, SOURCES, MissingRawFileError, load
from vulnlake.manifest import ManifestEntry
from vulnlake.parse.inventory import components, purl

if TYPE_CHECKING:
    from vulnlake.remote_raw import RemoteRaw


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="vulnlake",
        description="Which CVEs matter today, and what was known about them on a past date.",
    )
    parser.add_argument("--version", action="version", version=f"vulnlake {version('vulnlake')}")
    parser.add_argument(
        "--data-dir", type=Path, default=Path("data"), help="local lake folder (default: data)"
    )
    parser.add_argument(
        "--lake",
        choices=("local", "aws"),
        default="local",
        help="where the lake is (default: local; aws needs VULNLAKE_BUCKET)",
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="command")

    extract = commands.add_parser("extract", help="fetch new raw files from a source")
    sources = extract.add_subparsers(dest="source", required=True, metavar="source")
    extract.set_defaults(run=_extract)
    sources.add_parser("kev", help="every version of the CISA KEV catalog").set_defaults(
        extractor=_extract_kev
    )
    sources.add_parser(
        "cve", help="every CVE record change since 2026-06-14 (first run: about 1 GB)"
    ).set_defaults(extractor=_extract_cve)
    epss_parser = sources.add_parser("epss", help="daily EPSS files")
    _add_from(epss_parser)
    epss_parser.set_defaults(extractor=_extract_epss)

    sources.add_parser(
        "osv", help="the assets in config/assets.yml, and the advisories that match them"
    ).set_defaults(extractor=_extract_osv)

    load_new = commands.add_parser("load", help="load new raw files into bronze")
    load_new.set_defaults(run=_load)

    pull = commands.add_parser(
        "pull", help="download the raw files that only the bucket has (needs --lake aws)"
    )
    pull.set_defaults(run=_pull_all)

    build = commands.add_parser("build", help="build and test the models, then the local extract")
    build.set_defaults(run=_build)

    daily = commands.add_parser(
        "daily", help="extract, load and build everything missed since the last run"
    )
    _add_from(daily)
    daily.set_defaults(run=_daily)

    check = commands.add_parser(
        "check-sources", help="fail if a live source has changed shape; saves nothing"
    )
    check.set_defaults(run=_check_sources)

    test = commands.add_parser("backtest", help="catch up, then write the backtest result")
    _add_from(test)
    test.add_argument("--no-fetch", action="store_true", help="use the tables already built")
    test.add_argument("--output", type=Path, default=Path("docs/backtest"))
    test.set_defaults(run=_backtest)

    as_of = commands.add_parser(
        "as-of", help="what was public about one CVE just before midnight UTC on a date"
    )
    as_of.add_argument("date", type=date.fromisoformat, help="YYYY-MM-DD, from 2026-06-15")
    as_of.add_argument("cve_id", type=_cve_id)
    as_of.set_defaults(run=_as_of)

    work = commands.add_parser("worklist", help="what to upgrade on one asset, in order")
    work.add_argument("asset_id")
    work.set_defaults(run=_worklist)

    commands.add_parser(
        "compare", help="fail if the local lake and the AWS lake differ; changes neither"
    ).set_defaults(run=_compare)

    run_dbt = commands.add_parser("dbt", help="run any dbt command with the frozen rules")
    run_dbt.add_argument("dbt_args", nargs=argparse.REMAINDER)
    run_dbt.set_defaults(run=_dbt)

    args = parser.parse_args(argv)
    args.raw_root = args.data_dir / "raw"
    args.database = args.data_dir / "lake.duckdb"
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    if args.lake == "aws":
        _check_aws(args)
    elif args.command == "pull":
        sys.exit("pull: it reads the bucket, so run it as: uv run vulnlake --lake aws pull")
    args.run(args)


def _check_aws(args: argparse.Namespace) -> None:
    """Stop early, before anything is fetched or written."""
    if args.command in ("backtest", "worklist"):  # they read the extract, or DuckDB itself
        sys.exit(f"{args.command}: run it locally")
    if args.command == "compare":
        sys.exit("compare: it always reads both lakes, so run it without --lake aws")
    # A list of what works, so that a command added later is refused until it is listed.
    needs_bucket = ("extract", "load", "pull", "build", "daily", "as-of", "dbt")
    if args.command not in (*needs_bucket, "check-sources"):
        sys.exit(f"{args.command}: not available on aws yet")
    uses_raw = args.command in ("extract", "load", "pull", "daily")
    if uses_raw and os.environ.get("VULNLAKE_SCHEMA_PREFIX"):
        sys.exit(
            f"{args.command}: unset VULNLAKE_SCHEMA_PREFIX. Only dbt uses it, "
            "so this would use the real raw files and bronze"
        )
    if args.command in needs_bucket and not os.environ.get("VULNLAKE_BUCKET"):
        sys.exit("--lake aws: set VULNLAKE_BUCKET to the name of the bucket")


def _region() -> str:
    return os.environ.get("AWS_REGION") or "us-east-1"


def _remote() -> RemoteRaw:
    # Imported here so that a local lake needs nothing from the `aws` dependency group.
    import boto3

    from vulnlake.remote_raw import RemoteRaw

    return RemoteRaw(os.environ["VULNLAKE_BUCKET"], boto3.client("s3", region_name=_region()))


def _pull(args: argparse.Namespace) -> None:
    if args.lake == "aws":
        print(f"raw: pulled {_remote().pull_manifests(args.raw_root)} manifests")


def _pull_all(args: argparse.Namespace) -> None:
    print(f"raw: pulled {_remote().pull(args.raw_root)} raw files")


def _push(args: argparse.Namespace) -> None:
    if args.lake == "aws":
        print(f"raw: pushed {_remote().push(args.raw_root)} files")


def _extract(args: argparse.Namespace) -> None:
    _pull(args)
    try:
        args.extractor(args)
    finally:
        _push(args)


def _add_from(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--from",
        dest="first",
        type=date.fromisoformat,
        default=date(2026, 6, 1),
        help="first EPSS score date (default: 2026-06-01; the data starts 2021-04-14)",
    )


def _extract_kev(args: argparse.Namespace) -> None:
    entries = kev.extract(
        url=kev.URL,
        raw_root=args.raw_root,
        cache=args.data_dir / "cache" / "kev-data.git",
        fetched_at=datetime.now(UTC),
    )
    _report("kev", entries)


def _report(source: str, entries: Sequence[ManifestEntry]) -> None:
    quarantined = sum(entry.status == "quarantined" for entry in entries)
    print(f"{source}: {len(entries)} new files, {quarantined} quarantined")


def _extract_cve(args: argparse.Namespace) -> None:
    entries = cve.extract(
        url=cve.URL,
        raw_root=args.raw_root,
        cache=args.data_dir / "cache" / "cvelistV5.git",
        first=cve.FIRST_DAY,
        fetched_at=datetime.now(UTC),
    )
    _report("cve", entries)


def _extract_epss(args: argparse.Namespace) -> None:
    now = datetime.now(UTC)
    result = epss.extract(
        raw_root=args.raw_root,
        first=max(args.first, epss.FIRST_DAY),
        last=now.date(),
        fetched_at=now,
        get=http.get,
    )
    _report("epss", result.entries)
    if result.new_gaps:
        for day in result.new_gaps:
            print(f"epss: no good file for {day}", file=sys.stderr)
        sys.exit(1)


def _extract_osv(args: argparse.Namespace) -> None:
    now = datetime.now(UTC)
    # Read first: a saved inventory that cannot be loaded would fail every later load.
    purls = _inventory_purls()
    _report("osv", osv.extract(purls, args.raw_root, now, get=http.get, post=http.post))
    # Saved last: if OSV is down, a changed inventory would be left without its matches.
    _report("inventory", inventory.extract(inventory.CONFIG, args.raw_root, now))


def _inventory_purls() -> list[str]:
    """Every package of every asset. Anything that bronze would refuse is an error."""
    purls: set[str] = set()
    for number, asset in enumerate(inventory.read(inventory.CONFIG), start=1):
        if not isinstance(asset.get("id"), str):
            raise ValueError(f"{inventory.CONFIG}, asset {number}: id must be text")
        if not isinstance(asset.get("is_exposed"), bool):
            raise ValueError(
                f"{inventory.CONFIG}, asset {number}: is_exposed must be true or false"
            )
        purls.update(purl(name, version) for name, version in components(asset["lockfile"]))
    return sorted(purls)


def _daily(args: argparse.Namespace) -> None:
    _pull(args)
    failed = []
    for source, extract in (
        ("kev", _extract_kev),
        ("cve", _extract_cve),
        ("osv", _extract_osv),
        ("epss", _extract_epss),
    ):
        try:
            extract(args)
        except SystemExit:  # an EPSS day without a good file, which it has reported
            failed.append(source)
        except Exception:
            logging.exception("%s failed", source)
            failed.append(source)
    # A failed push stops here: nothing is loaded before its raw file is in S3.
    _push(args)
    # A failed source still fails the run, but not before the rest is usable.
    failed += _load_bronze(args)
    _build(args)
    _exit_if_failed("daily", failed)


def _exit_if_failed(command: str, sources: Sequence[str]) -> None:
    if sources:
        names = ", ".join(dict.fromkeys(sources))  # one may have failed to extract and to load
        print(f"{command}: failed sources: {names}", file=sys.stderr)
        sys.exit(1)


def _yesterday() -> date:
    """The last day that is over, so that two runs on one day agree."""
    return datetime.now(UTC).date() - timedelta(days=1)


def _build(args: argparse.Namespace) -> None:
    output = dbt.run(args.database, "build", lake=args.lake)
    for test, rows in dbt.warnings(output):
        print(f"dbt: warning: {test}, rows: {rows}", file=sys.stderr)
    if args.lake == "local":
        extract_parquet.write(
            args.database, args.data_dir / "extract", dbt.load_rules(), _yesterday()
        )
    print("dbt: build passed")


def _cve_id(text: str) -> str:
    if not re.fullmatch(r"CVE-\d+-\d+", text):
        raise argparse.ArgumentTypeError(f"not a CVE ID: {text!r}")
    return text


def _as_of(args: argparse.Namespace) -> None:
    output = dbt.run(
        args.database,
        *("--quiet", "show", "--select", "known_as_of", "--output", "json"),
        variables={"as_of": f"{args.date} 00:00:00", "cve_id": args.cve_id},
        lake=args.lake,
    )
    print(json.dumps(json.loads(output[output.index("{") :])["show"], indent=2))


def _worklist(args: argparse.Namespace) -> None:
    tiers = [tier["name"] for tier in dbt.load_rules()["tiers"]]
    try:
        with extract_parquet.connect(args.data_dir / "extract") as connection:
            work = worklist.read(connection, args.asset_id, tiers)
    except LookupError as error:
        sys.exit(str(error))
    print(worklist.render(work, tiers))


def _dbt(args: argparse.Namespace) -> None:
    print(dbt.run(args.database, *args.dbt_args, lake=args.lake))


def _backtest(args: argparse.Namespace) -> None:
    if not args.no_fetch:
        _daily(args)
    try:
        report = backtest.write_report(
            database=args.database,
            raw_root=args.raw_root,
            folder=args.output,
            rules=dbt.load_rules(),
            last=_yesterday(),
        )
    except backtest.ReportRefusedError as error:
        sys.exit(str(error))
    print(f"backtest: wrote {report}")


def _compare(args: argparse.Namespace) -> None:
    if os.environ.get("VULNLAKE_SCHEMA_PREFIX"):
        sys.exit("compare: unset VULNLAKE_SCHEMA_PREFIX. It would still read the real tables")
    bucket = os.environ.get("VULNLAKE_BUCKET")
    if not bucket:
        sys.exit("compare: set VULNLAKE_BUCKET to the name of the bucket")
    if not args.database.exists():
        sys.exit(f"compare: no local lake at {args.database}")
    same = True
    with glue_catalog(bucket, _region()) as catalog, compare.workspace(args.database) as connection:
        for result in compare.compare_tables(connection, catalog):
            print(compare.render_table(result), flush=True)
            same = same and result.same
        try:
            local, remote = compare.summaries(connection, dbt.load_rules(), _yesterday())
        except compare.BacktestError as error:
            print(f"backtest: not compared: {error}")
            same = False
        else:
            print(compare.render_summary("local", local))
            print(compare.render_summary("AWS", remote))
            print(local["caveat"])
            same = same and local == remote
    if not same:
        sys.exit("compare: the lakes differ")
    print("compare: the lakes are the same")


def _check_sources(_: argparse.Namespace) -> None:
    problems = source_check.check(get=http.get, now=datetime.now(UTC))
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        sys.exit(1)
    print("sources: no changes")


def _load(args: argparse.Namespace) -> None:
    _pull(args)
    # A failed push stops here: nothing is loaded before its raw file is in S3.
    _push(args)
    _exit_if_failed("load", _load_bronze(args))


def _load_bronze(args: argparse.Namespace) -> list[str]:
    """Load every source that can be loaded. Returns the names of the others."""
    failed: list[str] = []
    aws = args.lake == "aws"
    fetch = partial(_remote().fetch, args.raw_root) if aws else None
    with (
        glue_catalog(os.environ["VULNLAKE_BUCKET"], _region())
        if aws
        else local_catalog(args.data_dir)
    ) as catalog:
        for source in SOURCES:
            # OSV was asked about one inventory. Beside an older one, matches would go missing.
            if source is OSV and INVENTORY.name in failed:
                print("osv: held back, because inventory was not loaded", file=sys.stderr)
                failed.append(source.name)
                continue
            try:
                result = load(catalog, args.raw_root, source, fetch=fetch)
            except MissingRawFileError as error:  # it says what to do, so no traceback
                print(f"{source.name}: {error}", file=sys.stderr)
                failed.append(source.name)
            except CommitFailedException:
                # Another writer is at work. Going on would race its load, and then its build.
                raise
            except Exception:
                logging.exception("%s was not loaded", source.name)
                failed.append(source.name)
            else:
                print(f"{source.name}: loaded {result.files} files, {result.rows} rows")
        if not aws:
            refresh_views(catalog, args.database)
    return failed
