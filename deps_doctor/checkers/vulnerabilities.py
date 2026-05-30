"""Check dependencies against the OSV vulnerability database."""

from __future__ import annotations

import time
from typing import Any, Optional

import requests

from deps_doctor.database import VulnerabilityDatabase
from deps_doctor.scanner import Dependency, Finding, Severity


class VulnerabilityChecker:
    """Query OSV.dev API and local database for known vulnerabilities."""

    SEVERITY_MAP = {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "MODERATE": Severity.MEDIUM,
        "LOW": Severity.LOW,
    }

    def __init__(self, config: Any, offline: bool = False) -> None:
        self.config = config
        self.offline = offline
        self.osv_endpoint = config.get("osv_endpoint", "https://api.osv.dev/v1/query")
        self.timeout = config.get("request_timeout", 30)
        self.db = VulnerabilityDatabase(config.get("cache_ttl_hours", 24))

    def check(self, deps: list[Dependency]) -> list[Finding]:
        """Check all dependencies for known vulnerabilities."""
        findings: list[Finding] = []
        unique_deps = {(d.name, d.ecosystem): d for d in deps if d.version and d.version not in ("local", "git", "workspace")}

        for (name, ecosystem), dep in unique_deps.items():
            osv_eco = self._map_ecosystem(ecosystem)
            if not osv_eco:
                continue

            # Check built-in database first (always available)
            builtin_vulns = self.db.lookup_builtin(name, ecosystem, dep.version)
            for vuln in builtin_vulns:
                findings.append(self._create_finding(dep, vuln))

            # Check cached results
            if not self.offline:
                cached = self.db.get_cached(name, osv_eco)
                if cached is not None:
                    for vuln in cached:
                        findings.append(self._create_finding(dep, vuln))
                    continue

                # Query OSV API
                try:
                    api_vulns = self._query_osv(name, osv_eco, dep.version)
                    if api_vulns:
                        self.db.set_cached(name, osv_eco, api_vulns)
                        for vuln in api_vulns:
                            findings.append(self._create_finding(dep, vuln))
                except Exception:
                    # Use built-in as fallback if API fails
                    pass

            time.sleep(0.1)  # Rate limiting

        return findings

    def _query_osv(self, package: str, ecosystem: str, version: str) -> list[dict]:
        """Query the OSV.dev API for vulnerabilities."""
        payload = {
            "package": {"name": package, "ecosystem": ecosystem},
            "version": version,
        }
        try:
            resp = requests.post(self.osv_endpoint, json=payload, timeout=self.timeout)
            if resp.status_code == 200:
                data = resp.json()
                vulns = data.get("vulns", [])
                return [
                    {
                        "id": v.get("id", ""),
                        "severity": self._extract_severity(v),
                        "cvss": self._extract_cvss(v),
                        "summary": v.get("summary", v.get("details", ""))[:200],
                        "fixed": self._extract_fixed(v),
                        "source": "osv.dev",
                    }
                    for v in vulns
                ]
        except Exception:
            pass
        return []

    def _extract_severity(self, vuln: dict) -> str:
        """Extract severity from OSV vulnerability data."""
        for sev_info in vuln.get("severity", []):
            sev = sev_info.get("score", "").upper()
            if sev in self.SEVERITY_MAP:
                return sev
        # Try CVSS
        cvss = self._extract_cvss(vuln)
        if cvss >= 9.0:
            return "CRITICAL"
        if cvss >= 7.0:
            return "HIGH"
        if cvss >= 4.0:
            return "MEDIUM"
        return "LOW"

    def _extract_cvss(self, vuln: dict) -> float:
        """Extract CVSS score from OSV data."""
        for sev_info in vuln.get("severity", []):
            score = sev_info.get("score")
            if isinstance(score, (int, float)):
                return float(score)
            # Parse "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" style
            if isinstance(score, str) and score.startswith("CVSS:"):
                try:
                    # Parse CVSS vector string — simplified
                    parts = score.split("/")
                    for part in parts:
                        if ":" in part:
                            _, val = part.split(":", 1)
                            if val in ("H", "C"):
                                return 9.0  # approximate critical
                            if val == "M":
                                return 6.0
                            if val == "L":
                                return 3.0
                except Exception:
                    pass
        return 0.0

    def _extract_fixed(self, vuln: dict) -> str:
        """Extract fixed version information."""
        fixed_versions = set()
        for affected in vuln.get("affected", []):
            for rang in affected.get("ranges", []):
                for event in rang.get("events", []):
                    if "fixed" in event:
                        fixed_versions.add(event["fixed"])
        return ", ".join(sorted(fixed_versions)) if fixed_versions else "unknown"

    def _map_ecosystem(self, ecosystem: str) -> str:
        """Map internal ecosystem names to OSV ecosystem names."""
        mapping = {
            "python": "PyPI",
            "node": "npm",
            "go": "Go",
            "rust": "crates.io",
        }
        return mapping.get(ecosystem, "")

    def _create_finding(self, dep: Dependency, vuln: dict) -> Finding:
        """Create a Finding from a vulnerability entry."""
        severity_str = vuln.get("severity", "MEDIUM").upper()
        severity = self.SEVERITY_MAP.get(severity_str, Severity.MEDIUM)

        cve = vuln.get("id", "")
        cvss = vuln.get("cvss", 0.0)
        summary = vuln.get("summary", "")
        fixed = vuln.get("fixed", "unknown")

        return Finding(
            dependency=dep,
            severity=severity,
            category="vulnerability",
            title=f"{cve}: {dep.name} {dep.version}",
            description=summary,
            recommendation=f"Upgrade {dep.name} to version(s): {fixed}. "
                           f"CVSS Score: {cvss}. Review the CVE for full impact assessment.",
            cve_id=cve,
            cvss_score=cvss,
        )
