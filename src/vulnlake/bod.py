"""The BOD 26-04 decision table, extended to CVEs without a full SSVC assessment."""

import hashlib
import json
from dataclasses import asdict, dataclass
from itertools import product
from pathlib import Path
from typing import Any

import yaml

SETTINGS = Path("config/bod.yml")
MISSING = "missing"

_KEV, _EXPOSED = "cisa:KEV:1.0.0", "cisa:PE:1.0.0"
_AUTOMATABLE, _IMPACT = "ssvc:A:2.0.0", "ssvc:TI:1.0.0"
_OUTCOME = "cisa:BOD2604:1.0.0"
# The words the CVE List uses, and the table's keys.
_AUTOMATABLE_KEYS = {"yes": "Y", "no": "N"}
_IMPACT_KEYS = {"total": "T", "partial": "P"}


@dataclass(frozen=True)
class Deadline:
    in_kev: bool
    is_exposed: bool
    automatable: str
    technical_impact: str
    outcome: str
    days: int | None
    ssvc_assumed: bool


@dataclass(frozen=True)
class Table:
    rows: list[Deadline]

    def as_variable(self) -> list[dict[str, Any]]:
        return [asdict(row) for row in self.rows]


def read_settings() -> dict[str, Any]:
    settings: dict[str, Any] = yaml.safe_load(SETTINGS.read_text(encoding="utf-8"))
    return settings


def load(settings: dict[str, Any] | None = None) -> Table:
    """One row for every combination, where either SSVC value may be missing."""
    settings = settings or read_settings()
    path = Path(settings["table"]["path"])
    content = path.read_bytes()
    if hashlib.sha256(content).hexdigest() != settings["table"]["sha256"]:
        raise ValueError(f"{path} does not match the hash in {SETTINGS}")
    published = json.loads(content)
    outcomes = {
        (row[_KEV], row[_EXPOSED], row[_AUTOMATABLE], row[_IMPACT]): row[_OUTCOME]
        for row in published["mapping"]
    }
    # The table lists outcomes from least to most urgent.
    urgency = [value["key"] for value in published["decision_points"][_OUTCOME]["values"]]

    rows = []
    for in_kev, is_exposed, automatable, impact in product(
        (True, False), (True, False), (*_AUTOMATABLE_KEYS, MISSING), (*_IMPACT_KEYS, MISSING)
    ):
        possible = [
            outcomes["Y" if in_kev else "N", "Y" if is_exposed else "N", a, i]
            for a in _keys(_AUTOMATABLE_KEYS, automatable)
            for i in _keys(_IMPACT_KEYS, impact)
        ]
        default = settings["missing_ssvc"]["in_kev" if in_kev else "not_in_kev"]
        pick = {"worst": max, "best": min}[default]
        outcome = pick(possible, key=urgency.index)
        rows.append(
            Deadline(
                in_kev=in_kev,
                is_exposed=is_exposed,
                automatable=automatable,
                technical_impact=impact,
                outcome=outcome,
                days=settings["days"][outcome],
                ssvc_assumed=MISSING in (automatable, impact),
            )
        )
    return Table(rows)


def _keys(keys: dict[str, str], value: str) -> list[str]:
    return list(keys.values()) if value == MISSING else [keys[value]]
