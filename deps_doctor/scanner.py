"""Scanner: orchestrates dependency discovery, analysis, and reporting.

Dataclasses for Dependency, Finding, and ScanResult define the data model.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Dependency:
    """A single project dependency."""

    name: str
    version: str
    ecosystem: str  # python, node, go, rust, docker
    latest_version: str = ""
    license: str = "unknown"
    is_direct: bool = True
    is_dev: bool = False
    file_path: str = ""
    spec: str = ""  # original version specifier (e.g., ">=2.0,<3.0")

    @property
    def severity(self) -> Severity:
        """Severity based on how outdated the package is."""
        if not self.latest_version or self.latest_version == self.version:
            return Severity.INFO
        try:
            from packaging.version import Version
            cur = Version(self.version.split("+")[0].split("-")[0])
            latest = Version(self.latest_version.split("+")[0].split("-")[0])
            if cur.major < latest.major - 1:
                return Severity.CRITICAL
            if cur.major < latest.major:
                return Severity.HIGH
            if cur.minor < latest.minor:
                return Severity.MEDIUM
            return Severity.LOW
        except Exception:
            return Severity.MEDIUM


@dataclass
class Finding:
    """A single issue found during dependency analysis."""

    dependency: Dependency
    severity: Severity
    category: str  # outdated, vulnerability, license, compatibility
    title: str
    description: str
    recommendation: str
    cve_id: str = ""
    cvss_score: float = 0.0

    def __hash__(self) -> int:
        return hash((self.dependency.name, self.category, self.title))


@dataclass
class ScanResult:
    """Aggregated result of a dependency scan."""

    dependencies: list[Dependency] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    health_score: int = 100
    health_grade: str = "A"
    duration_seconds: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def total_deps(self) -> int:
        return len(self.dependencies)

    @property
    def outdated_count(self) -> int:
        return len([f for f in self.findings if f.category == "outdated"])

    @property
    def vulnerability_count(self) -> int:
        return len([f for f in self.findings if f.category == "vulnerability"])

    @property
    def license_issues(self) -> int:
        return len([f for f in self.findings if f.category == "license"])

    @property
    def by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return counts


def compute_health_score(deps: list[Dependency], findings: list[Finding]) -> tuple[int, str]:
    """Compute a health score and letter grade.

    Start at 100, deduct for each issue weighted by severity.
    """
    score = 100
    deductions = {
        Severity.CRITICAL: 20,
        Severity.HIGH: 10,
        Severity.MEDIUM: 5,
        Severity.LOW: 2,
        Severity.INFO: 1,
    }

    for f in findings:
        score -= deductions.get(f.severity, 1)

    # Additional deductions for outdated packages
    for dep in deps:
        if dep.severity == Severity.CRITICAL:
            score -= 5
        elif dep.severity == Severity.HIGH:
            score -= 3

    score = max(0, min(100, score))

    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    return score, grade


class Scanner:
    """Orchestrates the full dependency scanning pipeline.

    Pipeline: detect → parse → check → score → report
    """

    def __init__(self, config: Any, project_path: str = ".") -> None:
        self.config = config
        self.project_path = project_path

    def scan(
        self,
        ecosystems: Optional[list[str]] = None,
        checks: Optional[list[str]] = None,
        offline: bool = False,
    ) -> ScanResult:
        """Run the full scan pipeline."""
        start = time.monotonic()

        if ecosystems is None:
            ecosystems = self._detect_ecosystems()
        if checks is None:
            checks = ["outdated", "vulnerabilities", "licenses", "compatibility"]

        all_deps: list[Dependency] = []
        findings: list[Finding] = []

        # Phase 1: Parse
        for eco in ecosystems:
            deps = self._parse_dependencies(eco)
            all_deps.extend(deps)

        # Phase 2: Check
        for check_type in checks:
            checker_results = self._run_check(check_type, all_deps, offline)
            findings.extend(checker_results)

        # Phase 3: Score
        score, grade = compute_health_score(all_deps, findings)

        elapsed = time.monotonic() - start
        return ScanResult(
            dependencies=all_deps,
            findings=findings,
            health_score=score,
            health_grade=grade,
            duration_seconds=round(elapsed, 2),
            metadata={
                "ecosystems": ecosystems,
                "checks_run": checks,
                "offline": offline,
            },
        )

    def _detect_ecosystems(self) -> list[str]:
        """Detect which package ecosystems are present."""
        from pathlib import Path
        root = Path(self.project_path)
        ecosystems = []
        detectors = [
            ("python", ["requirements.txt", "pyproject.toml", "setup.py", "setup.cfg", "Pipfile"]),
            ("node", ["package.json", "yarn.lock", "package-lock.json"]),
            ("go", ["go.mod"]),
            ("rust", ["Cargo.toml"]),
            ("docker", ["Dockerfile", "docker-compose.yml"]),
        ]
        for eco, files in detectors:
            if any((root / f).exists() for f in files):
                ecosystems.append(eco)
        return ecosystems or ["python"]

    def _parse_dependencies(self, ecosystem: str) -> list[Dependency]:
        """Parse dependency files for a given ecosystem."""
        try:
            if ecosystem == "python":
                from deps_doctor.parsers.python_req import parse_requirements, parse_pyproject
                deps = parse_requirements(self.project_path)
                deps.extend(parse_pyproject(self.project_path))
                return deps
            elif ecosystem == "node":
                from deps_doctor.parsers.node_package import parse_package_json
                return parse_package_json(self.project_path)
            elif ecosystem == "go":
                from deps_doctor.parsers.go_mod import parse_go_mod
                return parse_go_mod(self.project_path)
            elif ecosystem == "rust":
                from deps_doctor.parsers.rust_cargo import parse_cargo_toml
                return parse_cargo_toml(self.project_path)
            elif ecosystem == "docker":
                from deps_doctor.parsers.dockerfile import parse_dockerfile
                return parse_dockerfile(self.project_path)
        except ImportError:
            pass
        return []

    def _run_check(self, check_type: str, deps: list[Dependency], offline: bool) -> list[Finding]:
        """Run a specific checker on the dependencies."""
        try:
            if check_type == "outdated":
                from deps_doctor.checkers.outdated import OutdatedChecker
                return OutdatedChecker(self.config, offline).check(deps)
            elif check_type == "vulnerabilities":
                from deps_doctor.checkers.vulnerabilities import VulnerabilityChecker
                return VulnerabilityChecker(self.config, offline).check(deps)
            elif check_type == "licenses":
                from deps_doctor.checkers.licenses import LicenseChecker
                return LicenseChecker(self.config, offline).check(deps)
            elif check_type == "compatibility":
                from deps_doctor.checkers.compatibility import CompatibilityChecker
                return CompatibilityChecker(self.config).check(deps)
        except ImportError:
            pass
        return []
