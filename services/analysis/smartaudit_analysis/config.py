"""Loads config/ranking.json and config/tools.json from the repository root (or SMARTAUDIT_CONFIG_DIR)."""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]


def config_dir() -> Path:
    return Path(os.environ.get("SMARTAUDIT_CONFIG_DIR", REPO_ROOT / "config"))


@lru_cache
def ranking_config() -> dict:
    cfg = json.loads((config_dir() / "ranking.json").read_text())
    total = sum(cfg["weights"].values())
    if abs(total - 1.0) > 1e-9:
        raise ValueError(f"ranking weights must sum to 1, got {total}")
    return cfg


@lru_cache
def tools_config() -> dict:
    return json.loads((config_dir() / "tools.json").read_text())


DEPTHS = ("quick", "full")


def tool_settings(tool: str, depth: str = "full") -> dict:
    """A tool's settings from tools.json; for a quick audit, the `quick` overrides are applied."""
    if depth not in DEPTHS:
        raise ValueError(f"unknown audit depth {depth!r}")
    cfg = tools_config()
    base = dict(cfg["tools"][tool])
    if depth == "quick":
        base.update(cfg.get("quick", {}).get(tool, {}))
    return base
