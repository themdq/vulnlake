"""The assets in config/assets.yml, with the text of each lockfile."""

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from vulnlake.extract.snapshot import save_if_changed
from vulnlake.manifest import ManifestEntry

SOURCE = "inventory"
CONFIG = Path("config/assets.yml")


def read(config: Path) -> list[dict[str, Any]]:
    """The assets, with each lockfile path replaced by the file's text."""
    assets: list[dict[str, Any]] = yaml.safe_load(config.read_text(encoding="utf-8"))["assets"]
    for asset in assets:
        asset["lockfile"] = (config.parent / asset["lockfile"]).read_text(encoding="utf-8")
    return assets


def extract(config: Path, raw_root: Path, fetched_at: datetime) -> list[ManifestEntry]:
    content = json.dumps({"assets": read(config)}, sort_keys=True).encode()
    return save_if_changed(raw_root, SOURCE, "inventory.json", content, fetched_at)
