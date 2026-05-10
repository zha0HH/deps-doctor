"""Configuration management for deps-doctor."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

import yaml


DEFAULT_CONFIG: dict[str, Any] = {
    "minimum_severity": "low",
    "fail_on": "high",
    "cache_ttl_hours": 24,
    "max_concurrent_requests": 10,
    "request_timeout": 30,
    "osv_endpoint": "https://api.osv.dev/v1/query",
    "allowed_licenses": [
        "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC",
        "Python-2.0", "MPL-2.0", "LGPL-2.1", "LGPL-3.0", "Unlicense",
    ],
    "blocked_licenses": [
        "GPL-3.0", "AGPL-3.0", "WTFPL",
    ],
    "ignored_packages": [],
    "severity_overrides": {},
    "custom_registries": {},
    "ignore_ecosystems": [],
}


class Config:
    """deps-doctor configuration."""

    def __init__(self, config_path: Optional[str] = None) -> None:
        self._raw: dict[str, Any] = dict(DEFAULT_CONFIG)
        self._path = self._discover_config(config_path)
        if self._path:
            self._raw = self._deep_merge(self._raw, self._load_yaml(self._path))

    def _discover_config(self, path: Optional[str] = None) -> Optional[str]:
        if path:
            p = Path(path)
            return str(p) if p.exists() else None
        cwd = Path.cwd()
        for parent in [cwd] + list(cwd.parents):
            candidate = parent / ".deps-doctor.yml"
            if candidate.exists():
                return str(candidate)
        return None

    @staticmethod
    def _load_yaml(path: str) -> dict[str, Any]:
        with open(path, "r", encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}

    @staticmethod
    def _deep_merge(base: dict, override: dict) -> dict:
        result = dict(base)
        for key, value in override.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = Config._deep_merge(result[key], value)
            else:
                result[key] = value
        return result

    def get(self, key: str, default: Any = None) -> Any:
        return self._raw.get(key, default)

    def generate_default(self, path: str = ".deps-doctor.yml") -> None:
        with open(path, "w", encoding="utf-8") as fh:
            yaml.dump(DEFAULT_CONFIG, fh, default_flow_style=False, sort_keys=False)
