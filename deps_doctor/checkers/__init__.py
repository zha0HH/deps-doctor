"""Dependency health checkers."""

from deps_doctor.checkers.outdated import OutdatedChecker
from deps_doctor.checkers.vulnerabilities import VulnerabilityChecker
from deps_doctor.checkers.licenses import LicenseChecker
from deps_doctor.checkers.compatibility import CompatibilityChecker

__all__ = ["OutdatedChecker", "VulnerabilityChecker", "LicenseChecker", "CompatibilityChecker"]
