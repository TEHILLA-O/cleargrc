"""Load YAML control catalogs and cross-framework mappings."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml

from cleargrc.models import Control, ControlMapping, Framework

DATA_DIR = Path(__file__).resolve().parent / "data"


def _read_yaml(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


@lru_cache(maxsize=1)
def list_frameworks() -> tuple[Framework, ...]:
    frameworks: list[Framework] = []
    for path in sorted(DATA_DIR.glob("*.yaml")):
        if path.name == "mappings.yaml":
            continue
        raw = _read_yaml(path)
        controls = [Control.model_validate(item) for item in raw.get("controls", [])]
        frameworks.append(
            Framework(
                id=raw["id"],
                name=raw["name"],
                version=str(raw.get("version", "")),
                description=raw.get("description", ""),
                controls=controls,
            )
        )
    return tuple(frameworks)


def get_framework(framework_id: str) -> Framework:
    for framework in list_frameworks():
        if framework.id == framework_id:
            return framework
    known = ", ".join(item.id for item in list_frameworks())
    raise KeyError(f"Unknown framework '{framework_id}'. Known: {known}")


@lru_cache(maxsize=1)
def load_mappings() -> tuple[ControlMapping, ...]:
    path = DATA_DIR / "mappings.yaml"
    raw = _read_yaml(path)
    return tuple(ControlMapping.model_validate(item) for item in raw.get("mappings", []))


def controls_for_check(check_id: str) -> list[tuple[str, Control]]:
    matches: list[tuple[str, Control]] = []
    for framework in list_frameworks():
        for control in framework.controls:
            if check_id in control.checks:
                matches.append((framework.id, control))
    return matches


def mapped_controls(framework_id: str, control_id: str) -> list[tuple[str, str]]:
    related: list[tuple[str, str]] = []
    for mapping in load_mappings():
        ids = mapping.controls.get(framework_id, [])
        if control_id not in ids:
            continue
        for other_fw, other_ids in mapping.controls.items():
            if other_fw == framework_id:
                continue
            for other_id in other_ids:
                related.append((other_fw, other_id))
    return related


def clear_catalog_cache() -> None:
    list_frameworks.cache_clear()
    load_mappings.cache_clear()
