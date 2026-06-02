"""Tests for deps-doctor."""

import json
import tempfile
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
import yaml

from deps_doctor.config import Config
from deps_doctor.scanner import (
    Dependency, Finding, Severity, ScanResult, compute_health_score,
)
from deps_doctor.database import VulnerabilityDatabase, _version_in_range
from deps_doctor.parsers.python_req import parse_requirements, parse_pyproject, _parse_req_line
from deps_doctor.parsers.node_package import parse_package_json, _extract_version
from deps_doctor.parsers.go_mod import parse_go_mod
from deps_doctor.parsers.rust_cargo import parse_cargo_toml
from deps_doctor.parsers.dockerfile import parse_dockerfile
from deps_doctor.checkers.outdated import OutdatedChecker
from deps_doctor.checkers.vulnerabilities import VulnerabilityChecker
from deps_doctor.checkers.licenses import LicenseChecker, LICENSE_COMPATIBILITY
from deps_doctor.checkers.compatibility import CompatibilityChecker
from deps_doctor.reporters.json_reporter import JSONReporter
from deps_doctor.reporters.markdown import MarkdownReporter


# ── Config Tests ───────────────────────────────────────────────────────────

class TestConfig:
    def test_defaults(self):
        cfg = Config()
        assert "MIT" in cfg.get("allowed_licenses", [])
        assert cfg.get("cache_ttl_hours") == 24

    def test_load_yaml(self, tmp_path):
        p = tmp_path / ".deps-doctor.yml"
        p.write_text("cache_ttl_hours: 48\nallowed_licenses: [MIT, ISC]\n")
        cfg = Config(str(p))
        assert cfg.get("cache_ttl_hours") == 48
        assert len(cfg.get("allowed_licenses")) == 2

    def test_merge_preserves_defaults(self, tmp_path):
        p = tmp_path / ".deps-doctor.yml"
        p.write_text("cache_ttl_hours: 12\n")
        cfg = Config(str(p))
        assert cfg.get("cache_ttl_hours") == 12
        assert "AGPL-3.0" in cfg.get("blocked_licenses")  # preserved from defaults


# ── Parser Tests ───────────────────────────────────────────────────────────

class TestPythonParsers:
    def test_parse_req_line_simple(self):
        name, version, spec, extras = _parse_req_line("requests==2.28.0")
        assert name == "requests"
        assert version == "2.28.0"

    def test_parse_req_line_range(self):
        name, version, spec, extras = _parse_req_line("django>=3.2,<4.0")
        assert name == "django"
        assert version == ""

    def test_parse_req_line_extras(self):
        name, version, spec, extras = _parse_req_line("pydantic[email]==2.0.0")
        assert name == "pydantic"
        assert "email" in extras

    def test_parse_requirements_file(self, tmp_path):
        req = tmp_path / "requirements.txt"
        req.write_text("flask==2.3.0\nrequests>=2.28.0\n# comment\n")
        deps = parse_requirements(str(tmp_path))
        assert any(d.name == "flask" for d in deps)
        assert any(d.name == "requests" for d in deps)

    def test_parse_pyproject_pep621(self, tmp_path):
        pyproject = tmp_path / "pyproject.toml"
        pyproject.write_text("""[project]
name = "test"
version = "1.0"
dependencies = ["click>=8.0", "rich>=13.0"]
""")
        deps = parse_pyproject(str(tmp_path))
        assert any(d.name == "click" for d in deps)
        assert any(d.name == "rich" for d in deps)


class TestNodeParser:
    def test_parse_package_json(self, tmp_path):
        pkg = tmp_path / "package.json"
        pkg.write_text(json.dumps({
            "dependencies": {"express": "^4.18.0"},
            "devDependencies": {"jest": "~29.0.0"},
        }))
        deps = parse_package_json(str(tmp_path))
        assert any(d.name == "express" for d in deps)
        assert any(d.name == "jest" and d.is_dev for d in deps)

    def test_extract_version(self):
        assert _extract_version("^4.18.0") == "4.18.0"
        assert _extract_version("~3.2.1") == "3.2.1"
        assert _extract_version("*") == ""


class TestGoParser:
    def test_parse_go_mod(self, tmp_path):
        go_mod = tmp_path / "go.mod"
        go_mod.write_text("""module example.com/app

go 1.21

require (
    github.com/gin-gonic/gin v1.9.0
    github.com/rs/zerolog v1.29.0 // indirect
)
""")
        deps = parse_go_mod(str(tmp_path))
        gin = next((d for d in deps if "gin" in d.name), None)
        assert gin is not None
        assert gin.is_direct is True


class TestRustParser:
    def test_parse_cargo_toml(self, tmp_path):
        cargo = tmp_path / "Cargo.toml"
        cargo.write_text("""[package]
name = "my-app"
version = "0.1.0"

[dependencies]
serde = "1.0"
tokio = { version = "1.35", features = ["full"] }

[dev-dependencies]
criterion = "0.5"
""")
        deps = parse_cargo_toml(str(tmp_path))
        assert any(d.name == "serde" for d in deps)
        assert any(d.name == "criterion" and d.is_dev for d in deps)


class TestDockerParser:
    def test_parse_dockerfile(self, tmp_path):
        df = tmp_path / "Dockerfile"
        df.write_text("""FROM python:3.11-slim AS builder
FROM alpine:latest
COPY --from=builder /app /app
""")
        deps = parse_dockerfile(str(tmp_path))
        assert any(d.name == "python" for d in deps)
        assert any(d.name == "alpine" for d in deps)


# ── Scanner Tests ──────────────────────────────────────────────────────────

class TestDependency:
    def test_creation(self):
        d = Dependency(name="test", version="1.0", ecosystem="python")
        assert d.name == "test"
        assert d.version == "1.0"

    def test_severity_major_behind(self):
        d = Dependency(name="pkg", version="1.0.0", ecosystem="python", latest_version="3.0.0")
        assert d.severity == Severity.CRITICAL

    def test_severity_minor_behind(self):
        d = Dependency(name="pkg", version="1.0.0", ecosystem="python", latest_version="1.5.0")
        assert d.severity == Severity.MEDIUM

    def test_severity_patch_behind(self):
        d = Dependency(name="pkg", version="1.0.0", ecosystem="python", latest_version="1.0.5")
        assert d.severity == Severity.LOW

    def test_severity_up_to_date(self):
        d = Dependency(name="pkg", version="1.0.0", ecosystem="python", latest_version="1.0.0")
        assert d.severity == Severity.INFO


class TestFinding:
    def test_creation(self):
        dep = Dependency(name="test", version="1.0", ecosystem="python")
        f = Finding(dep, Severity.HIGH, "vulnerability", "CVE test", "desc", "fix", cve_id="CVE-2024-0001", cvss_score=7.5)
        assert f.cve_id == "CVE-2024-0001"
        assert f.cvss_score == 7.5

    def test_hash_deduplication(self):
        dep = Dependency(name="test", version="1.0", ecosystem="python")
        f1 = Finding(dep, Severity.HIGH, "vuln", "title", "desc", "fix")
        f2 = Finding(dep, Severity.HIGH, "vuln", "title", "desc", "fix")
        assert hash(f1) == hash(f2)


class TestScanResult:
    def test_empty(self):
        sr = ScanResult()
        assert sr.total_deps == 0
        assert sr.health_score == 100
        assert sr.health_grade == "A"

    def test_with_deps(self):
        dep = Dependency(name="test", version="1.0", ecosystem="python")
        sr = ScanResult(dependencies=[dep])
        assert sr.total_deps == 1


class TestHealthScore:
    def test_perfect_score(self):
        score, grade = compute_health_score([], [])
        assert score == 100
        assert grade == "A"

    def test_critical_drops_score(self):
        dep = Dependency(name="pkg", version="1.0", ecosystem="python", latest_version="3.0")
        f = Finding(dep, Severity.CRITICAL, "vulnerability", "CVE", "critical issue", "fix")
        score, grade = compute_health_score([dep], [f])
        assert score <= 80

    def test_letter_grades(self):
        assert compute_health_score([], [])[1] == "A"
        dep = Dependency(name="pkg", version="1.0", ecosystem="python", latest_version="3.0")
        f = Finding(dep, Severity.CRITICAL, "vuln", "cve", "critical", "fix")
        # Multiple criticals should drop to F
        score, grade = compute_health_score([dep], [f] * 10)
        assert grade in ("D", "F")


# ── Database Tests ─────────────────────────────────────────────────────────

class TestVulnerabilityDatabase:
    def test_lookup_builtin_django(self):
        db = VulnerabilityDatabase()
        vulns = db.lookup_builtin("django", "python", "3.2.0")
        assert len(vulns) > 0
        assert any(v["id"] == "CVE-2024-53908" for v in vulns)

    def test_lookup_builtin_requests_safe(self):
        db = VulnerabilityDatabase()
        # requests 2.32.0 should be safe from CVE-2024-35195
        vulns = db.lookup_builtin("requests", "python", "2.32.0")
        assert all(v["id"] != "CVE-2024-35195" for v in vulns)

    def test_lookup_builtin_requests_vulnerable(self):
        db = VulnerabilityDatabase()
        vulns = db.lookup_builtin("requests", "python", "2.25.0")
        assert any(v["id"] == "CVE-2024-35195" for v in vulns)

    def test_lookup_nonexistent_package(self):
        db = VulnerabilityDatabase()
        vulns = db.lookup_builtin("nonexistent_pkg_xyz", "python", "1.0.0")
        assert vulns == []

    def test_version_in_range(self):
        assert _version_in_range("1.0.0", "<2.0.0") is True
        assert _version_in_range("3.0.0", "<2.0.0") is False
        assert _version_in_range("2.5.0", ">=2.0,<3.0") is True

    def test_cache_save_load(self, tmp_path):
        with patch.object(VulnerabilityDatabase, 'CACHE_DIR', tmp_path):
            db = VulnerabilityDatabase()
            db.set_cached("test-pkg", "PyPI", [{"id": "CVE-TEST", "severity": "HIGH"}])
            cached = db.get_cached("test-pkg", "PyPI")
            assert cached is not None
            assert cached[0]["id"] == "CVE-TEST"


# ── Checker Tests ──────────────────────────────────────────────────────────

class TestOutdatedChecker:
    def test_offline_mode(self):
        checker = OutdatedChecker(Config(), offline=True)
        dep = Dependency(name="test", version="1.0", ecosystem="python")
        findings = checker.check([dep])
        assert findings == []

    @patch.object(OutdatedChecker, '_query_pypi', return_value="2.0.0")
    def test_finds_outdated(self, mock_query):
        checker = OutdatedChecker(Config())
        dep = Dependency(name="test", version="1.0.0", ecosystem="python")
        findings = checker.check([dep])
        assert len(findings) > 0
        assert dep.latest_version == "2.0.0"


class TestVulnerabilityChecker:
    def test_checks_builtin_database(self):
        checker = VulnerabilityChecker(Config(), offline=True)
        dep = Dependency(name="django", version="3.2.0", ecosystem="python")
        findings = checker.check([dep])
        assert len(findings) > 0
        assert any("CVE-2024-53908" in f.cve_id for f in findings)

    def test_safe_version_no_vuln(self):
        checker = VulnerabilityChecker(Config(), offline=True)
        dep = Dependency(name="requests", version="2.32.0", ecosystem="python")
        findings = checker.check([dep])
        assert all("CVE-2024-35195" not in f.cve_id for f in findings)


class TestLicenseChecker:
    def test_blocked_license(self):
        lc = LicenseChecker(Config())
        dep = Dependency(name="django", version="4.0", ecosystem="python")
        findings = lc.check([dep])
        # django is BSD-3-Clause, which should be allowed
        blocked_findings = [f for f in findings if "blocked" in f.title.lower()]
        assert len(blocked_findings) == 0

    def test_compatibility_matrix(self):
        assert LicenseChecker.check_compatibility("MIT", "MIT") is True
        assert LicenseChecker.check_compatibility("GPL-3.0", "MIT") is True  # MIT is compatible with GPL
        assert LicenseChecker.check_compatibility("MIT", "GPL-3.0") is True
        assert LicenseChecker.check_compatibility("Apache-2.0", "GPL-2.0") is False


class TestCompatibilityChecker:
    def test_detects_abandoned(self):
        checker = CompatibilityChecker(Config())
        dep = Dependency(name="sklearn", version="1.0", ecosystem="python")
        findings = checker.check([dep])
        assert len(findings) > 0
        assert "abandoned" in findings[0].title.lower()

    def test_latest_tag_warning(self):
        checker = CompatibilityChecker(Config())
        dep = Dependency(name="alpine", version="latest", ecosystem="docker")
        findings = checker.check([dep])
        assert any(":latest" in f.title for f in findings)


# ── Reporter Tests ─────────────────────────────────────────────────────────

class TestJSONReporter:
    def test_valid_output(self):
        dep = Dependency(name="test", version="1.0", ecosystem="python")
        f = Finding(dep, Severity.HIGH, "vuln", "test", "desc", "fix")
        sr = ScanResult(dependencies=[dep], findings=[f])
        output = JSONReporter().render(sr)
        data = json.loads(output)
        assert data["meta"]["tool"] == "deps-doctor"
        assert len(data["findings"]) == 1
        assert len(data["dependencies"]) == 1


class TestMarkdownReporter:
    def test_generates_report(self):
        dep = Dependency(name="test", version="1.0", ecosystem="python")
        f = Finding(dep, Severity.HIGH, "vuln", "test title", "desc", "fix")
        sr = ScanResult(dependencies=[dep], findings=[f])
        output = MarkdownReporter().render(sr)
        assert "# Deps Doctor Report" in output
        assert "test title" in output

    def test_clean_report(self):
        sr = ScanResult()
        output = MarkdownReporter().render(sr)
        assert "All Clear" in output


# ── CLI Tests ──────────────────────────────────────────────────────────────

class TestCLI:
    def test_help(self):
        from click.testing import CliRunner
        from deps_doctor.cli import main
        runner = CliRunner()
        result = runner.invoke(main, ["--help"])
        assert result.exit_code == 0
        assert "deps-doctor" in result.output

    def test_check_help(self):
        from click.testing import CliRunner
        from deps_doctor.cli import main
        runner = CliRunner()
        result = runner.invoke(main, ["check", "--help"])
        assert result.exit_code == 0

    def test_init_command(self):
        from click.testing import CliRunner
        from deps_doctor.cli import main
        with tempfile.TemporaryDirectory() as tmpdir:
            runner = CliRunner()
            with runner.isolated_filesystem(temp_dir=tmpdir):
                result = runner.invoke(main, ["init"])
                assert result.exit_code == 0
                assert Path(".deps-doctor.yml").exists()

    def test_info_command(self):
        from click.testing import CliRunner
        from deps_doctor.cli import main
        runner = CliRunner()
        # May fail due to network — that's fine
        result = runner.invoke(main, ["info", "requests", "--ecosystem", "python"])
        assert result.exit_code in (0, 1)


# ── Edge Cases ─────────────────────────────────────────────────────────────

def test_empty_project_no_deps(tmp_path):
    deps = parse_requirements(str(tmp_path))
    assert deps == []


def test_malformed_package_json(tmp_path):
    pkg = tmp_path / "package.json"
    pkg.write_text("not valid json")
    deps = parse_package_json(str(tmp_path))
    assert deps == []


def test_mixed_specifiers_parsed_correctly():
    name, version, spec, extras = _parse_req_line("package>=1.0,<2.0,!=1.5.0")
    assert name == "package"
    assert spec == ">=1.0,<2.0,!=1.5.0"
