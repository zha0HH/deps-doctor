# Deps Doctor

[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Dependency health diagnostics for open source projects.** Scans your dependency files across multiple ecosystems, checks for outdated packages, queries the OSV vulnerability database, detects license conflicts, and generates comprehensive, actionable reports with health scores.

## Features

- **Multi-ecosystem support**: Python (requirements.txt, pyproject.toml, setup.py), Node (package.json), Go (go.mod), Rust (Cargo.toml), Docker (Dockerfile)
- **Outdated checking**: Queries PyPI, npm, crates.io, and Go proxy for latest versions
- **Vulnerability scanning**: Built-in database of 21+ real CVEs plus live OSV.dev API queries
- **License auditing**: Known license database, compatibility matrix, blocked license detection
- **Compatibility checks**: Abandoned/renamed packages, known conflicts, Docker :latest warnings
- **Health score**: A-F letter grade with weighted severity deductions
- **Multiple output formats**: Terminal (rich), JSON, Markdown
- **Offline mode**: Works without network using built-in vulnerability database and cached data
- **CI-ready**: GitHub Actions workflow with automatic issue creation

## Quick Start

### Installation

```bash
pip install deps-doctor
```

### Basic usage

```bash
# Scan all ecosystems in the current directory
deps-doctor check

# Scan only Python dependencies
deps-doctor check --ecosystem python

# JSON output for programmatic use
deps-doctor check --format json

# Run offline (no network calls)
deps-doctor check --offline

# Only check for vulnerabilities
deps-doctor vulns

# Only check for outdated packages  
deps-doctor outdated

# License audit only
deps-doctor licenses

# Get detailed info about a package
deps-doctor info django --ecosystem python
```

### Initialize config

```bash
deps-doctor init
```

Creates `.deps-doctor.yml`:

```yaml
cache_ttl_hours: 24
allowed_licenses:
  - MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, ...
blocked_licenses:
  - GPL-3.0, AGPL-3.0
ignored_packages: []
```

## Supported Ecosystems

| Ecosystem | Files | Registry |
|-----------|-------|----------|
| Python | requirements.txt, pyproject.toml, setup.py, setup.cfg | PyPI |
| Node.js | package.json, package-lock.json | npm |
| Go | go.mod | proxy.golang.org |
| Rust | Cargo.toml | crates.io |
| Docker | Dockerfile | Docker Hub |

## How the Health Score Works

The health score starts at 100 and deducts points based on findings:

- **CRITICAL** finding: -20 points (e.g., remote code execution vulnerability)
- **HIGH** finding: -10 points (e.g., SQL injection, blocked license)
- **MEDIUM** finding: -5 points (e.g., major version behind)
- **LOW** finding: -2 points (e.g., minor version behind)

Additional deductions for packages that are multiple major versions behind.

```
A (90-100): Excellent — all deps healthy
B (80-89):  Good — minor issues
C (70-79):  Fair — several issues need attention
D (60-69):  Poor — significant risks
F (<60):    Critical — immediate action required
```

## Built-in Vulnerability Database

Deps Doctor ships with a built-in database of real CVEs for common packages:

| Package | CVE | Severity |
|---------|-----|----------|
| django <3.2.25 | CVE-2024-53908 | CRITICAL |
| requests <2.32.0 | CVE-2024-35195 | MEDIUM |
| pyyaml <6.0.1 | CVE-2020-14343 | CRITICAL |
| lodash <4.17.21 | CVE-2021-23337 | HIGH |
| axios <1.7.4 | CVE-2024-39338 | HIGH |
| golang.org/x/net <0.17.0 | CVE-2023-44487 | HIGH |

This data works offline. The OSV.dev API is queried in online mode for comprehensive coverage.

## License Compatibility

Deps Doctor includes a built-in compatibility matrix showing which licenses work together:

- **MIT** → Compatible with everything
- **Apache-2.0** → Compatible with most, NOT with GPL-2.0
- **GPL-3.0** → Compatible with MIT, Apache-2.0, but NOT with GPL-2.0
- **AGPL-3.0** → Most restrictive — compatible only with GPL-3.0+, AGPL-3.0

## GitHub Actions

```yaml
# .github/workflows/deps.yml
name: Dependency Check
on:
  schedule:
    - cron: '0 8 * * 1'  # Weekly on Monday
  push:
    branches: [main]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - run: pip install deps-doctor
      - run: deps-doctor check --fail-on high
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run tests: `pytest`
5. Open a pull request

## License

MIT License.
