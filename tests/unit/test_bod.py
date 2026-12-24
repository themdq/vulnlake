import json
from pathlib import Path

import pytest

from vulnlake import bod


@pytest.fixture(scope="module")
def table() -> dict[tuple[bool, bool, str, str], bod.Deadline]:
    return {
        (row.in_kev, row.is_exposed, row.automatable, row.technical_impact): row
        for row in bod.load().rows
    }


@pytest.mark.parametrize(
    ("case", "outcome", "days"),
    [
        ((True, True, "yes", "total"), "3DF", 3),
        ((True, True, "yes", "partial"), "3D", 3),
        ((False, True, "yes", "total"), "3D", 3),
        ((False, True, "no", "partial"), "60D", 60),
        ((False, False, "no", "total"), "FSU", None),
    ],
)
def test_assessed_cves_follow_the_published_table(
    table: dict[tuple[bool, bool, str, str], bod.Deadline],
    case: tuple[bool, bool, str, str],
    outcome: str,
    days: int | None,
) -> None:
    row = table[case]
    assert (row.outcome, row.days, row.ssvc_assumed) == (outcome, days, False)


@pytest.mark.parametrize(
    ("case", "outcome"),
    [
        ((True, True, "missing", "missing"), "3DF"),  # in KEV: worst case
        ((True, True, "no", "missing"), "3DF"),
        ((True, True, "missing", "partial"), "3D"),
        ((False, True, "missing", "missing"), "60D"),  # not in KEV: best case
        ((False, True, "yes", "missing"), "14D"),
        ((False, False, "missing", "missing"), "FSU"),
    ],
)
def test_missing_ssvc_uses_the_default_and_says_so(
    table: dict[tuple[bool, bool, str, str], bod.Deadline],
    case: tuple[bool, bool, str, str],
    outcome: str,
) -> None:
    assert (table[case].outcome, table[case].ssvc_assumed) == (outcome, True)


def test_every_combination_has_one_row(
    table: dict[tuple[bool, bool, str, str], bod.Deadline],
) -> None:
    assert len(table) == len(bod.load().rows) == 2 * 2 * 3 * 3


def test_an_edited_table_is_refused(tmp_path: Path) -> None:
    settings = json.loads(json.dumps(bod.read_settings()))
    changed = tmp_path / "table.json"
    changed.write_text(Path(settings["table"]["path"]).read_text("utf-8").replace("14D", "60D"))
    settings["table"]["path"] = str(changed)

    with pytest.raises(ValueError, match="does not match"):
        bod.load(settings)
