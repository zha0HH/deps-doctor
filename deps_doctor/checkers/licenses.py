"""License checking — detect, verify, and check compatibility of dependency licenses."""

from __future__ import annotations

from typing import Any, Optional

import requests

from deps_doctor.scanner import Dependency, Finding, Severity


# License compatibility matrix
# True = compatible, False = incompatible
LICENSE_COMPATIBILITY: dict[str, dict[str, bool]] = {
    "MIT": {"MIT": True, "Apache-2.0": True, "BSD-2-Clause": True, "BSD-3-Clause": True,
            "ISC": True, "GPL-2.0": True, "GPL-3.0": True, "LGPL-2.1": True, "LGPL-3.0": True,
            "MPL-2.0": True, "AGPL-3.0": True, "Unlicense": True, "Python-2.0": True},
    "Apache-2.0": {"MIT": True, "Apache-2.0": True, "BSD-2-Clause": True, "BSD-3-Clause": True,
                   "ISC": True, "GPL-2.0": False, "GPL-3.0": True, "LGPL-2.1": True, "LGPL-3.0": True,
                   "MPL-2.0": True, "AGPL-3.0": True, "Unlicense": True, "Python-2.0": True},
    "GPL-3.0": {"MIT": True, "Apache-2.0": True, "BSD-2-Clause": True, "BSD-3-Clause": True,
                "ISC": True, "GPL-2.0": False, "GPL-3.0": True, "LGPL-2.1": False, "LGPL-3.0": True,
                "MPL-2.0": False, "AGPL-3.0": False, "Unlicense": True, "Python-2.0": True},
    "GPL-2.0": {"MIT": True, "Apache-2.0": False, "BSD-2-Clause": True, "BSD-3-Clause": True,
                "ISC": True, "GPL-2.0": True, "GPL-3.0": False, "LGPL-2.1": True, "LGPL-3.0": False,
                "MPL-2.0": False, "AGPL-3.0": False, "Unlicense": True, "Python-2.0": True},
    "AGPL-3.0": {"MIT": False, "Apache-2.0": False, "BSD-2-Clause": False, "BSD-3-Clause": False,
                 "ISC": False, "GPL-2.0": False, "GPL-3.0": False, "LGPL-2.1": False, "LGPL-3.0": True,
                 "MPL-2.0": False, "AGPL-3.0": True, "Unlicense": False, "Python-2.0": False},
}

# Common package → license mapping (built-in fallback)
KNOWN_LICENSES: dict[str, str] = {
    "requests": "Apache-2.0",
    "django": "BSD-3-Clause",
    "flask": "BSD-3-Clause",
    "fastapi": "MIT",
    "click": "BSD-3-Clause",
    "rich": "MIT",
    "pytest": "MIT",
    "numpy": "BSD-3-Clause",
    "pandas": "BSD-3-Clause",
    "scipy": "BSD-3-Clause",
    "sqlalchemy": "MIT",
    "pydantic": "MIT",
    "uvicorn": "BSD-3-Clause",
    "gunicorn": "MIT",
    "celery": "BSD-3-Clause",
    "redis": "MIT",
    "psycopg2": "LGPL-3.0",
    "pillow": "MIT-CMU",
    "matplotlib": "PSF",
    "seaborn": "BSD-3-Clause",
    "scikit-learn": "BSD-3-Clause",
    "pytorch": "BSD-3-Clause",
    "tensorflow": "Apache-2.0",
    "transformers": "Apache-2.0",
    "openai": "MIT",
    "langchain": "MIT",
    "lodash": "MIT",
    "express": "MIT",
    "axios": "MIT",
    "react": "MIT",
    "vue": "MIT",
    "next": "MIT",
    "prisma": "Apache-2.0",
    "typescript": "Apache-2.0",
    "tailwindcss": "MIT",
    "eslint": "MIT",
    "prettier": "MIT",
    "webpack": "MIT",
    "vite": "MIT",
    "jest": "MIT",
    "mocha": "MIT",
}


class LicenseChecker:
    """Check dependency licenses for compatibility and compliance."""

    def __init__(self, config: Any, offline: bool = False) -> None:
        self.config = config
        self.offline = offline
        self.allowed = config.get("allowed_licenses", [])
        self.blocked = config.get("blocked_licenses", [])

    def check(self, deps: list[Dependency]) -> list[Finding]:
        """Check all dependencies for license issues."""
        findings: list[Finding] = []

        for dep in deps:
            license_name = self._detect_license(dep)

            # Check blocked licenses
            for blocked in self.blocked:
                if blocked.lower() in license_name.lower():
                    findings.append(Finding(
                        dependency=dep,
                        severity=Severity.HIGH,
                        category="license",
                        title=f"Blocked license: {license_name}",
                        description=f"Dependency {dep.name} uses {license_name}, which is in the blocked licenses list.",
                        recommendation=f"Replace {dep.name} with an alternative that uses a compatible license, or seek legal review.",
                    ))
                    break

            # Check unknown license
            if license_name == "unknown" or license_name == "UNKNOWN":
                findings.append(Finding(
                    dependency=dep,
                    severity=Severity.MEDIUM,
                    category="license",
                    title=f"Unknown license for {dep.name}",
                    description="This package has no identifiable license. It may not be safe to use.",
                    recommendation="Verify the package's license manually on its repository or PyPI/npm page.",
                ))

            # Check copyleft in permissive project
            if license_name in ("GPL-3.0", "AGPL-3.0", "GPL-2.0"):
                findings.append(Finding(
                    dependency=dep,
                    severity=Severity.MEDIUM,
                    category="license",
                    title=f"Copyleft license: {license_name}",
                    description=f"{dep.name} uses {license_name}, which is a strong copyleft license. "
                                 "If your project uses a permissive license, this may impose additional obligations.",
                    recommendation="Review copyleft implications or find a permissively-licensed alternative.",
                ))

        return findings

    def _detect_license(self, dep: Dependency) -> str:
        """Detect the license for a dependency."""
        # Check known licenses first
        pkg_lower = dep.name.lower()
        if pkg_lower in KNOWN_LICENSES:
            return KNOWN_LICENSES[pkg_lower]

        # Try to query registry
        if not self.offline:
            try:
                if dep.ecosystem == "python":
                    return self._query_pypi_license(dep.name)
                elif dep.ecosystem == "node":
                    return self._query_npm_license(dep.name)
            except Exception:
                pass

        return "unknown"

    def _query_pypi_license(self, package: str) -> str:
        """Query PyPI for license information."""
        resp = requests.get(f"https://pypi.org/pypi/{package}/json", timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            info = data.get("info", {})
            return info.get("license", info.get("classifiers", [""])[0] if info.get("classifiers") else "unknown")
        return "unknown"

    def _query_npm_license(self, package: str) -> str:
        """Query npm registry for license."""
        resp = requests.get(
            f"https://registry.npmjs.org/{package}",
            headers={"Accept": "application/vnd.npm.install-v1+json"},
            timeout=10,
        )
        if resp.status_code == 200:
            data = resp.json()
            return data.get("license", "unknown")
        return "unknown"

    @staticmethod
    def check_compatibility(dep_license: str, project_license: str) -> bool:
        """Check if a dependency license is compatible with the project license."""
        project_compat = LICENSE_COMPATIBILITY.get(project_license, {})
        return project_compat.get(dep_license, True)  # default to compatible if unknown
