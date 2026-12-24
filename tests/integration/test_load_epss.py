import gzip
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from vulnlake.lake.catalog import local_catalog
from vulnlake.lake.load import LoadResult, load_epss
from vulnlake.raw_store import RawStore


def save(tmp_path: Path, day: date, score: float, run_id: str = "run-1", hours: int = 13) -> None:
    text = f"#model_version:v1,score_date:{day}T12:00:00Z\ncve,epss,percentile\nCVE-1-1,{score},1\n"
    noon = datetime(day.year, day.month, day.day, 12, tzinfo=UTC)
    RawStore(tmp_path / "raw").save(
        source="epss",
        source_version=day.isoformat(),
        source_date=day,
        run_id=run_id,
        filename=f"epss_scores-{day}.csv.gz",
        content=gzip.compress(text.encode()),
        known_at=noon,
        fetched_at=noon + timedelta(hours=hours),
    )


def test_reloading_and_refetching_a_day_never_duplicates_it(tmp_path: Path) -> None:
    may, june = date(2026, 5, 31), date(2026, 6, 1)
    save(tmp_path, may, 0.1)
    save(tmp_path, june, 0.2)
    with local_catalog(tmp_path) as catalog:
        assert load_epss(catalog, tmp_path / "raw") == LoadResult(files=2, rows=2)
        assert load_epss(catalog, tmp_path / "raw") == LoadResult(files=0, rows=0)

        save(tmp_path, june, 0.3, run_id="run-2", hours=14)
        load_epss(catalog, tmp_path / "raw")

        table = catalog.load_table("bronze.epss_daily")
        rows = table.scan().to_arrow().to_pylist()
        assert sorted((row["score_date"], row["epss"]) for row in rows) == [(may, 0.1), (june, 0.3)]
        assert [field.name for field in table.spec().fields] == ["score_date_month"]
