"""Load compiled rules.generated.json and data/tlds.json from package data or repo root."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _find_data_file(filename: str, data_dir: str | None = None) -> Path:
    if data_dir:
        p = Path(data_dir) / filename
        if p.is_file():
            return p
        raise FileNotFoundError(f"{p} not found")
    pkg_data = Path(__file__).resolve().parent / "data" / filename
    if pkg_data.is_file():
        return pkg_data
    repo_data = Path(__file__).resolve().parents[2] / "dsl" / filename
    if repo_data.is_file():
        return repo_data
    raise FileNotFoundError(f"cannot locate {filename} in package data or repo data/")


def load_rules_data(data_dir: str | None = None) -> dict[str, Any]:
    path = _find_data_file("rules.generated.json", data_dir)
    return json.loads(path.read_text(encoding="utf-8"))


def load_tlds_data() -> dict[str, Any]:
    path = _find_data_file("tlds.json", None)
    return json.loads(path.read_text(encoding="utf-8"))
