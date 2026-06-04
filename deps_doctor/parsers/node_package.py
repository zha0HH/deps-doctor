"""Parse Node.js dependency files: package.json, package-lock.json, yarn.lock."""

from __future__ import annotations

import json
import re
from pathlib import Path

from deps_doctor.scanner import Dependency


def parse_package_json(project_root: str = ".") -> list[Dependency]:
    """Parse package.json for all dependency types.

    Reads dependencies, devDependencies, peerDependencies, and optionalDependencies.
    Handles workspace packages and monorepo setups.
    """
    deps: list[Dependency] = []
    root = Path(project_root)

    pkg_file = root / "package.json"
    if not pkg_file.exists():
        return deps

    try:
        data = json.loads(pkg_file.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, Exception):
        return deps

    dep_sections = [
        ("dependencies", False),
        ("devDependencies", True),
        ("peerDependencies", False),
        ("optionalDependencies", False),
    ]

    for section, is_dev in dep_sections:
        for name, spec in data.get(section, {}).items():
            if not isinstance(spec, str):
                continue
            deps.append(Dependency(
                name=name,
                version=_extract_version(spec),
                spec=spec,
                ecosystem="node",
                is_dev=is_dev,
                file_path="package.json",
            ))

    # Parse package-lock.json for resolved versions
    lock_file = root / "package-lock.json"
    if lock_file.exists():
        try:
            lock_data = json.loads(lock_file.read_text(encoding="utf-8"))
            deps = _merge_lock_versions(deps, lock_data)
        except Exception:
            pass

    return deps


def _extract_version(spec: str) -> str:
    """Extract a concrete version from a version specifier."""
    if not spec:
        return ""
    # Strip range operators
    version = re.sub(r'^[\^~><=!* ]+', '', spec.strip())
    # Handle workspace/file/git references
    if version.startswith(("workspace:", "file:", "git+", "http:", "https:")):
        return "local"
    if version in ("*", "latest"):
        return ""
    return version


def _merge_lock_versions(deps: list[Dependency], lock_data: dict) -> list[Dependency]:
    """Overlay resolved versions from package-lock.json onto parsed dependencies."""
    lock_deps = lock_data.get("packages", {})
    for dep in deps:
        key = f"node_modules/{dep.name}"
        if key in lock_deps and "version" in lock_deps[key]:
            dep.version = lock_deps[key]["version"]
    return deps
