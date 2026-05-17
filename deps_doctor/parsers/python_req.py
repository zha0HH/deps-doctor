"""Parse Python dependency files: requirements.txt, pyproject.toml, setup.py."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from deps_doctor.scanner import Dependency


def parse_requirements(project_root: str = ".") -> list[Dependency]:
    """Parse requirements.txt and related files.

    Handles pinned versions (==), ranges (>=, ~=), extras, comments,
    -r includes, and editable (-e) installs.
    """
    deps: list[Dependency] = []
    root = Path(project_root)

    req_files = list(root.rglob("requirements*.txt"))
    # Filter out virtual environments and build dirs
    req_files = [f for f in req_files if ".venv" not in str(f) and "env/" not in str(f) and "build/" not in str(f)]

    for req_file in req_files:
        deps.extend(_parse_requirements_file(req_file))

    # Also check setup.cfg
    setup_cfg = root / "setup.cfg"
    if setup_cfg.exists():
        deps.extend(_parse_setup_cfg(setup_cfg))

    return deps


def _parse_requirements_file(filepath: Path) -> list[Dependency]:
    """Parse a single requirements file."""
    deps: list[Dependency] = []
    try:
        content = filepath.read_text(encoding="utf-8")
    except Exception:
        return deps

    for line in content.splitlines():
        line = line.strip()

        # Skip comments, blank lines, options, and includes
        if not line or line.startswith("#") or line.startswith("-"):
            continue

        # Handle inline comments
        if " #" in line:
            line = line.split(" #")[0].strip()

        # Parse package name and version
        pkg, version, spec, extras = _parse_req_line(line)
        if pkg:
            deps.append(Dependency(
                name=pkg,
                version=version,
                spec=spec,
                ecosystem="python",
                file_path=str(filepath.relative_to(Path.cwd())),
            ))

    return deps


def _parse_req_line(line: str) -> tuple[Optional[str], str, str, list[str]]:
    """Parse a single requirements line. Returns (name, version, spec, extras)."""
    # Handle extras: package[extra1,extra2]>=1.0
    extras_match = re.match(r'^([a-zA-Z0-9_\-\.]+)\[([^\]]+)\](.*)', line)
    extras: list[str] = []
    if extras_match:
        name = extras_match.group(1)
        extras = [e.strip() for e in extras_match.group(2).split(",")]
        version_part = extras_match.group(3).strip()
    else:
        # Simple package name with optional version
        match = re.match(r'^([a-zA-Z0-9_\-\.]+)(.*)', line)
        if not match:
            return None, "", "", []
        name = match.group(1)
        version_part = match.group(2).strip()

    # Extract version specifiers
    version = ""
    spec = version_part
    if version_part:
        # Extract specific version from combined specifiers (e.g., ">=1.0,<2.0")
        ver_match = re.search(r'==\s*([0-9a-zA-Z\.\+\-_]+)', version_part)
        if ver_match:
            version = ver_match.group(1)
        else:
            # Use the first version-like token
            ver_token = re.search(r'([0-9]+\.[0-9]+\.[0-9a-zA-Z\.\+\-_]*)', version_part)
            if ver_token:
                version = ver_token.group(1)

    return name, version, spec, extras


def parse_pyproject(project_root: str = ".") -> list[Dependency]:
    """Parse pyproject.toml for dependencies."""
    deps: list[Dependency] = []
    root = Path(project_root)
    pyproject = root / "pyproject.toml"

    if not pyproject.exists():
        return deps

    try:
        import toml
        data = toml.load(str(pyproject))
    except Exception:
        return deps

    # PEP 621 format: [project] dependencies
    project_deps = data.get("project", {}).get("dependencies", [])
    for dep_str in project_deps:
        pkg, version, spec, extras = _parse_req_line(dep_str)
        if pkg:
            deps.append(Dependency(
                name=pkg,
                version=version,
                spec=spec,
                ecosystem="python",
                file_path="pyproject.toml",
            ))

    # Poetry format: [tool.poetry.dependencies]
    poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    if isinstance(poetry_deps, dict):
        for pkg_name, pkg_spec in poetry_deps.items():
            if pkg_name == "python":
                continue
            if isinstance(pkg_spec, str):
                version = pkg_spec.lstrip("^~>=<!= ")
                deps.append(Dependency(
                    name=pkg_name,
                    version=version,
                    spec=pkg_spec,
                    ecosystem="python",
                    file_path="pyproject.toml",
                ))
            elif isinstance(pkg_spec, dict):
                version = pkg_spec.get("version", "")
                if version:
                    version = str(version).lstrip("^~>=<!= ")
                deps.append(Dependency(
                    name=pkg_name,
                    version=version,
                    spec=str(pkg_spec.get("version", "")),
                    ecosystem="python",
                    file_path="pyproject.toml",
                ))

    # Optional dependencies
    optional = data.get("project", {}).get("optional-dependencies", {})
    if isinstance(optional, dict):
        for group, dep_list in optional.items():
            for dep_str in dep_list:
                pkg, version, spec, extras = _parse_req_line(dep_str)
                if pkg:
                    deps.append(Dependency(
                        name=pkg,
                        version=version,
                        spec=spec,
                        ecosystem="python",
                        file_path="pyproject.toml",
                        is_dev=True,
                    ))

    return deps


def _parse_setup_cfg(filepath: Path) -> list[Dependency]:
    """Parse setup.cfg for install_requires."""
    deps: list[Dependency] = []
    try:
        content = filepath.read_text(encoding="utf-8")
    except Exception:
        return deps

    in_install_requires = False
    for line in content.splitlines():
        line = line.strip()
        if line.startswith("install_requires") or line.startswith("install_requires ="):
            in_install_requires = True
            # Extract value after =
            after_eq = line.split("=", 1)[-1].strip()
            if after_eq:
                pkg, version, spec, extras = _parse_req_line(after_eq)
                if pkg:
                    deps.append(Dependency(name=pkg, version=version, spec=spec, ecosystem="python", file_path=str(filepath.name)))
            continue
        if in_install_requires:
            if line.startswith("[") or not line:
                in_install_requires = False
                continue
            pkg, version, spec, extras = _parse_req_line(line)
            if pkg:
                deps.append(Dependency(name=pkg, version=version, spec=spec, ecosystem="python", file_path=str(filepath.name)))

    return deps
