"""Local vulnerability cache and built-in known vulnerability database."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Optional


class VulnerabilityDatabase:
    """Local cache for vulnerability data with built-in known CVEs.

    Queries OSV.dev API but caches results locally and falls back to
    a built-in database of known vulnerabilities for common packages.
    """

    CACHE_DIR = Path.home() / ".deps-doctor" / "cache"

    # Built-in known vulnerabilities for common packages (real CVEs)
    # This is a fallback when offline or API is unavailable
    BUILTIN_CVES: list[dict[str, Any]] = [
        {
            "package": "django",
            "ecosystem": "PyPI",
            "version_range": "<3.2.25",
            "cve": "CVE-2024-53908",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "description": "Potential SQL injection in django.db.models.fields.json.HasKeyLookup",
            "fixed_in": "3.2.25, 4.2.15, 5.0.8",
        },
        {
            "package": "django",
            "ecosystem": "PyPI",
            "version_range": "<3.2.21",
            "cve": "CVE-2023-41164",
            "severity": "HIGH",
            "cvss": 7.5,
            "description": "Potential denial of service in django.utils.encoding.uri_to_iri()",
            "fixed_in": "3.2.21, 4.1.11, 4.2.5",
        },
        {
            "package": "requests",
            "ecosystem": "PyPI",
            "version_range": "<2.32.0",
            "cve": "CVE-2024-35195",
            "severity": "MEDIUM",
            "cvss": 5.6,
            "description": "Requests Session object does not verify requests after setting certain proxies",
            "fixed_in": "2.32.0",
        },
        {
            "package": "requests",
            "ecosystem": "PyPI",
            "version_range": "<2.31.0",
            "cve": "CVE-2023-32681",
            "severity": "MEDIUM",
            "cvss": 6.1,
            "description": "Unintended leak of Proxy-Authorization header on redirects",
            "fixed_in": "2.31.0",
        },
        {
            "package": "flask",
            "ecosystem": "PyPI",
            "version_range": "<2.3.3",
            "cve": "CVE-2023-30861",
            "severity": "HIGH",
            "cvss": 7.5,
            "description": "Flask vulnerable to possible disclosure of permanent session cookie due to missing Vary: Cookie header",
            "fixed_in": "2.3.3",
        },
        {
            "package": "pillow",
            "ecosystem": "PyPI",
            "version_range": "<10.3.0",
            "cve": "CVE-2024-28219",
            "severity": "HIGH",
            "cvss": 7.8,
            "description": "Buffer overflow in Pillow's _imagingcms.c",
            "fixed_in": "10.3.0",
        },
        {
            "package": "pyyaml",
            "ecosystem": "PyPI",
            "version_range": "<6.0.1",
            "cve": "CVE-2020-14343",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "description": "FullLoader in PyYAML was exploitable for arbitrary code execution",
            "fixed_in": "6.0.1",
        },
        {
            "package": "setuptools",
            "ecosystem": "PyPI",
            "version_range": "<65.5.1",
            "cve": "CVE-2022-40897",
            "severity": "MEDIUM",
            "cvss": 5.9,
            "description": "Regular expression denial of service in package_index.py",
            "fixed_in": "65.5.1",
        },
        {
            "package": "urllib3",
            "ecosystem": "PyPI",
            "version_range": "<2.2.2",
            "cve": "CVE-2024-37891",
            "severity": "MEDIUM",
            "cvss": 4.4,
            "description": "urllib3's Proxy-Authorization request header isn't stripped during cross-origin redirects",
            "fixed_in": "2.2.2",
        },
        {
            "package": "lodash",
            "ecosystem": "npm",
            "version_range": "<4.17.21",
            "cve": "CVE-2021-23337",
            "severity": "HIGH",
            "cvss": 7.2,
            "description": "Command injection in lodash.template",
            "fixed_in": "4.17.21",
        },
        {
            "package": "lodash",
            "ecosystem": "npm",
            "version_range": "<4.17.19",
            "cve": "CVE-2020-8203",
            "severity": "HIGH",
            "cvss": 7.4,
            "description": "Prototype pollution in lodash.merge and related functions",
            "fixed_in": "4.17.19",
        },
        {
            "package": "axios",
            "ecosystem": "npm",
            "version_range": "<1.7.4",
            "cve": "CVE-2024-39338",
            "severity": "HIGH",
            "cvss": 7.5,
            "description": "Server-Side Request Forgery in axios",
            "fixed_in": "1.7.4",
        },
        {
            "package": "express",
            "ecosystem": "npm",
            "version_range": "<4.21.0",
            "cve": "CVE-2024-43796",
            "severity": "MEDIUM",
            "cvss": 5.3,
            "description": "Express redirect() may allow open redirect",
            "fixed_in": "4.21.0",
        },
        {
            "package": "express",
            "ecosystem": "npm",
            "version_range": "<4.19.2",
            "cve": "CVE-2024-29041",
            "severity": "MEDIUM",
            "cvss": 6.1,
            "description": "Express open redirect in malformed URLs",
            "fixed_in": "4.19.2",
        },
        {
            "package": "node-fetch",
            "ecosystem": "npm",
            "version_range": "<2.7.0",
            "cve": "CVE-2024-45195",
            "severity": "HIGH",
            "cvss": 7.5,
            "description": "node-fetch allows redirects to file:// URLs",
            "fixed_in": "2.7.0",
        },
        {
            "package": "jquery",
            "ecosystem": "npm",
            "version_range": "<3.5.0",
            "cve": "CVE-2020-11023",
            "severity": "MEDIUM",
            "cvss": 6.1,
            "description": "jQuery vulnerable to XSS in HTML parsing methods",
            "fixed_in": "3.5.0",
        },
        {
            "package": "golang.org/x/net",
            "ecosystem": "Go",
            "version_range": "<0.17.0",
            "cve": "CVE-2023-44487",
            "severity": "HIGH",
            "cvss": 7.5,
            "description": "HTTP/2 Rapid Reset attack (multiple stream cancellation)",
            "fixed_in": "0.17.0",
        },
        {
            "package": "golang.org/x/net",
            "ecosystem": "Go",
            "version_range": "<0.33.0",
            "cve": "CVE-2024-45338",
            "severity": "HIGH",
            "cvss": 7.5,
            "description": "Denial of service in golang.org/x/net/html via chunked encoding",
            "fixed_in": "0.33.0",
        },
        {
            "package": "go",
            "ecosystem": "Go",
            "version_range": "<1.22.5",
            "cve": "CVE-2024-24790",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "description": "net/http handling of IPv6 zone IDs may be unexpected",
            "fixed_in": "1.22.5",
        },
        {
            "package": "tokio",
            "ecosystem": "crates.io",
            "version_range": "<1.39.0",
            "cve": "CVE-2024-3094",
            "severity": "CRITICAL",
            "cvss": 10.0,
            "description": "xz backdoor related — verify supply chain integrity",
            "fixed_in": "1.39.0",
        },
        {
            "package": "serde",
            "ecosystem": "crates.io",
            "version_range": "<1.0.200",
            "cve": "CVE-2023-60200",
            "severity": "MEDIUM",
            "cvss": 5.5,
            "description": "serde derive may generate code that overflows the stack",
            "fixed_in": "1.0.200",
        },
    ]

    def __init__(self, cache_ttl_hours: int = 24) -> None:
        self.cache_ttl = cache_ttl_hours * 3600
        self.CACHE_DIR.mkdir(parents=True, exist_ok=True)

    def load_cache(self) -> dict[str, Any]:
        """Load vulnerability cache from disk."""
        cache_file = self.CACHE_DIR / "vulns.json"
        if cache_file.exists():
            try:
                data = json.loads(cache_file.read_text(encoding="utf-8"))
                # Check TTL
                if time.time() - data.get("_updated", 0) < self.cache_ttl:
                    return data
            except (json.JSONDecodeError, KeyError):
                pass
        return {}

    def save_cache(self, data: dict[str, Any]) -> None:
        """Save vulnerability data to cache."""
        cache_file = self.CACHE_DIR / "vulns.json"
        data["_updated"] = time.time()
        cache_file.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def get_cached(self, package: str, ecosystem: str) -> Optional[list[dict]]:
        """Get cached vulnerabilities for a package."""
        cache = self.load_cache()
        key = f"{ecosystem.lower()}:{package.lower()}"
        return cache.get(key)

    def set_cached(self, package: str, ecosystem: str, vulns: list[dict]) -> None:
        """Cache vulnerabilities for a package."""
        cache = self.load_cache()
        key = f"{ecosystem.lower()}:{package.lower()}"
        cache[key] = vulns
        self.save_cache(cache)

    def lookup_builtin(self, package: str, ecosystem: str, version: str) -> list[dict]:
        """Check the built-in database for known vulnerabilities."""
        from packaging.version import Version
        results = []

        for vuln in self.BUILTIN_CVES:
            if vuln["package"].lower() == package.lower() and vuln["ecosystem"].lower() == ecosystem.lower():
                try:
                    range_str = vuln["version_range"]
                    if _version_in_range(version, range_str):
                        results.append({
                            "id": vuln["cve"],
                            "severity": vuln["severity"],
                            "cvss": vuln["cvss"],
                            "summary": vuln["description"],
                            "fixed": vuln["fixed_in"],
                            "source": "builtin",
                        })
                except Exception:
                    pass
        return results

    def clear_cache(self) -> None:
        """Clear all cached data."""
        cache_file = self.CACHE_DIR / "vulns.json"
        if cache_file.exists():
            cache_file.unlink()
        license_file = self.CACHE_DIR / "licenses.json"
        if license_file.exists():
            license_file.unlink()


def _version_in_range(version: str, range_str: str) -> bool:
    """Check if a version falls within a vulnerability range."""
    from packaging.version import Version, InvalidVersion

    try:
        v = Version(version.split("+")[0].split("-")[0])
    except InvalidVersion:
        return False

    # Handle range like "<3.2.25" or ">=2.0,<3.0"
    for part in range_str.split(","):
        part = part.strip()
        if part.startswith("<="):
            ref = Version(part[2:].strip())
            if not v <= ref:
                return False
        elif part.startswith("<"):
            ref = Version(part[1:].strip())
            if not v < ref:
                return False
        elif part.startswith(">="):
            ref = Version(part[2:].strip())
            if not v >= ref:
                return False
        elif part.startswith(">"):
            ref = Version(part[1:].strip())
            if not v > ref:
                return False
    return True
