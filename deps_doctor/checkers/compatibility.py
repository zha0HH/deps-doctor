"""Compatibility checks — abandoned packages, naming conflicts, ecosystem conflicts."""

from __future__ import annotations

from typing import Any, Optional

from deps_doctor.scanner import Dependency, Finding, Severity


# Known abandoned, renamed, or superseded packages
ABANDONED_PACKAGES: dict[str, dict[str, str]] = {
    "python": {
        "pil": "pillow",
        "bs4": "beautifulsoup4",
        "sklearn": "scikit-learn",
        "tensorflow-gpu": "tensorflow",
        "keras": "tf-keras",
        "flask-restplus": "flask-restx",
        "python-oauth2": "oauthlib",
        "distribute": "setuptools",
        "BeautifulSoup": "beautifulsoup4",
    },
    "node": {
        "core-js": "core-js (still maintained, verify version)",
        "left-pad": "REMOVED — use built-in String.padStart()",
        "request": "node-fetch or axios",
        "request-promise": "node-fetch or axios",
        "event-stream": "REMOVED due to malicious code incident",
        "hoek": "REMOVED",
        "flatmap-stream": "REMOVED — malicious",
        "babel-eslint": "@babel/eslint-parser",
        "rollup-plugin-babel": "@rollup/plugin-babel",
        "gulp-util": "REMOVED",
        "phantomjs": "puppeteer or playwright",
        "phantomjs-prebuilt": "puppeteer or playwright",
    },
}

# Known package conflicts (two packages that don't work together)
KNOWN_CONFLICTS: list[tuple[str, str, str, str]] = [
    ("python", "django", "django-cms", "May require incompatible Django versions"),
    ("python", "sqlalchemy", "flask-sqlalchemy", "Ensure version compatibility"),
    ("node", "react", "react-dom", "Must use matching versions"),
    ("node", "vue", "typescript", "Ensure vue-tsc version matches"),
]


class CompatibilityChecker:
    """Check for compatibility issues between packages and ecosystems."""

    def __init__(self, config: Any) -> None:
        self.config = config

    def check(self, deps: list[Dependency]) -> list[Finding]:
        """Run all compatibility checks."""
        findings: list[Finding] = []

        findings.extend(self._check_abandoned(deps))
        findings.extend(self._check_conflicts(deps))
        findings.extend(self._check_latest_tag_warnings(deps))

        return findings

    def _check_abandoned(self, deps: list[Dependency]) -> list[Finding]:
        """Check for abandoned, renamed, or removed packages."""
        findings: list[Finding] = []

        for dep in deps:
            eco_abandoned = ABANDONED_PACKAGES.get(dep.ecosystem, {})
            name_lower = dep.name.lower()

            if name_lower in eco_abandoned:
                replacement = eco_abandoned[name_lower]
                findings.append(Finding(
                    dependency=dep,
                    severity=Severity.HIGH,
                    category="compatibility",
                    title=f"Abandoned/renamed package: {dep.name}",
                    description=f"{dep.name} is abandoned, renamed, or superseded. Consider switching to {replacement}.",
                    recommendation=f"Replace '{dep.name}' with '{replacement}'. Review migration guides before upgrading.",
                ))

        return findings

    def _check_conflicts(self, deps: list[Dependency]) -> list[Finding]:
        """Check for known incompatibilities between packages."""
        findings: list[Finding] = []
        dep_names = {(d.ecosystem, d.name.lower()) for d in deps}

        for eco, pkg_a, pkg_b, reason in KNOWN_CONFLICTS:
            if (eco, pkg_a) in dep_names and (eco, pkg_b) in dep_names:
                dep_a = next(d for d in deps if d.ecosystem == eco and d.name.lower() == pkg_a)
                findings.append(Finding(
                    dependency=dep_a,
                    severity=Severity.MEDIUM,
                    category="compatibility",
                    title=f"Potential conflict: {pkg_a} + {pkg_b}",
                    description=f"{pkg_a} and {pkg_b} may be incompatible. {reason}.",
                    recommendation=f"Verify version compatibility between {pkg_a} and {pkg_b}. Check both projects' release notes.",
                ))

        return findings

    def _check_latest_tag_warnings(self, deps: list[Dependency]) -> list[Finding]:
        """Flag Docker images using :latest tag."""
        findings: list[Finding] = []

        for dep in deps:
            if dep.ecosystem == "docker" and dep.version == "latest":
                findings.append(Finding(
                    dependency=dep,
                    severity=Severity.WARNING,
                    category="compatibility",
                    title=f"{dep.name} uses :latest tag",
                    description="Using :latest tag means builds are not reproducible. A future pull may include breaking changes.",
                    recommendation=f"Pin {dep.name} to a specific version or digest (e.g., {dep.name}@sha256:...) for deterministic builds.",
                ))

        return findings
