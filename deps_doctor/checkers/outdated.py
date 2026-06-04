"""Check for outdated packages across ecosystems."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Optional

import requests

from deps_doctor.scanner import Dependency, Finding, Severity

REGISTRY_URLS = {
    "python": "https://pypi.org/pypi/{package}/json",
    "node": "https://registry.npmjs.org/{package}",
    "rust": "https://crates.io/api/v1/crates/{package}",
}


class OutdatedChecker:
    """Check dependencies against package registries for newer versions."""

    def __init__(self, config: Any, offline: bool = False) -> None:
        self.config = config
        self.offline = offline
        self.max_workers = min(config.get("max_concurrent_requests", 10), 10)
        self.timeout = config.get("request_timeout", 30)
        self._cache: dict[str, Optional[str]] = {}

    def check(self, deps: list[Dependency]) -> list[Finding]:
        """Check all dependencies for outdated versions."""
        if self.offline:
            return []

        findings: list[Finding] = []
        unique_deps = {(d.name, d.ecosystem): d for d in deps if d.version and d.version not in ("local", "git", "workspace")}

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self._get_latest_version, eco, name): (name, eco)
                for name, eco in unique_deps
            }

            for future in as_completed(futures):
                name, eco = futures[future]
                try:
                    latest = future.result()
                except Exception:
                    continue

                if not latest:
                    continue

                dep = unique_deps[(name, eco)]
                dep.latest_version = latest

                severity = dep.severity
                if severity != Severity.INFO:
                    findings.append(Finding(
                        dependency=dep,
                        severity=severity,
                        category="outdated",
                        title=f"{dep.name} is outdated",
                        description=f"{dep.name} is at version {dep.version}, latest is {latest}. "
                                      f"{'Critical: multiple major versions behind!' if severity == Severity.CRITICAL else 'Upgrade recommended.'}",
                        recommendation=f"Upgrade {dep.name} from {dep.version} to {latest}. "
                                       f"Review the changelog for breaking changes.",
                    ))

        return findings

    def _get_latest_version(self, ecosystem: str, package: str) -> Optional[str]:
        """Query the appropriate registry for the latest version."""
        cache_key = f"{ecosystem}:{package}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        result = None
        if ecosystem == "python":
            result = self._query_pypi(package)
        elif ecosystem == "node":
            result = self._query_npm(package)
        elif ecosystem == "rust":
            result = self._query_crates(package)
        elif ecosystem == "go":
            result = self._query_go_proxy(package)

        self._cache[cache_key] = result
        return result

    def _query_pypi(self, package: str) -> Optional[str]:
        """Query PyPI for the latest version."""
        try:
            url = REGISTRY_URLS["python"].format(package=package)
            resp = requests.get(url, timeout=self.timeout)
            if resp.status_code == 200:
                data = resp.json()
                return data.get("info", {}).get("version")
        except Exception:
            pass
        return None

    def _query_npm(self, package: str) -> Optional[str]:
        """Query npm registry for the latest version."""
        try:
            url = REGISTRY_URLS["node"].format(package=package)
            # Use abbreviated metadata to reduce payload
            resp = requests.get(url, headers={"Accept": "application/vnd.npm.install-v1+json"}, timeout=self.timeout)
            if resp.status_code == 200:
                data = resp.json()
                return data.get("dist-tags", {}).get("latest")
        except Exception:
            pass
        return None

    def _query_crates(self, package: str) -> Optional[str]:
        """Query crates.io for the latest version."""
        try:
            url = REGISTRY_URLS["rust"].format(package=package)
            resp = requests.get(url, headers={"User-Agent": "deps-doctor/0.1.0"}, timeout=self.timeout)
            if resp.status_code == 200:
                data = resp.json()
                return data.get("crate", {}).get("max_stable_version") or data.get("crate", {}).get("max_version")
        except Exception:
            pass
        return None

    def _query_go_proxy(self, package: str) -> Optional[str]:
        """Query Go module proxy for the latest version."""
        try:
            url = f"https://proxy.golang.org/{package}/@latest"
            resp = requests.get(url, timeout=self.timeout)
            if resp.status_code == 200:
                data = resp.json()
                return data.get("Version", "").lstrip("v")
        except Exception:
            pass
        return None
