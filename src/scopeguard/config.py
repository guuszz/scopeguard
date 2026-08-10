"""YAML configuration loading and validation."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .core import Scope, ScopeError


@dataclass(frozen=True)
class ScopeConfig:
    version: int
    engagement: str
    allow: list[str]
    deny: list[str]

    def compile(self) -> Scope:
        return Scope(self.allow, self.deny)


def _string_list(value: Any, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ScopeError(f"rules.{field} must be a list of strings")
    return value


def load_config(path: str | Path) -> ScopeConfig:
    source = Path(path)
    if not source.is_file():
        raise ScopeError(f"scope file not found: {source}")
    try:
        data = yaml.safe_load(source.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ScopeError(f"invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ScopeError("scope document must be a mapping")
    if data.get("version") != 1:
        raise ScopeError("unsupported scope version; expected version: 1")
    engagement = data.get("engagement", "unnamed")
    if not isinstance(engagement, str) or not engagement.strip():
        raise ScopeError("engagement must be a non-empty string")
    rules = data.get("rules")
    if not isinstance(rules, dict):
        raise ScopeError("rules must be a mapping")
    allow = _string_list(rules.get("allow"), "allow")
    deny = _string_list(rules.get("deny"), "deny")
    config = ScopeConfig(1, engagement.strip(), allow, deny)
    config.compile()
    return config

