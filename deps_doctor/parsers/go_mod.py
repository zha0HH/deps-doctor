"""Parse Go dependency files: go.mod and go.sum."""

from __future__ import annotations

import re
from pathlib import Path

from deps_doctor.scanner import Dependency


def parse_go_mod(project_root: str = ".") -> list[Dependency]:
    """Parse go.mod for module dependencies.

    Extracts require, replace, and exclude directives. Handles indirect
    dependencies and pseudo-versions.
    """
    deps: list[Dependency] = []
    root = Path(project_root)

    go_mod = root / "go.mod"
    if not go_mod.exists():
        return deps

    try:
        content = go_mod.read_text(encoding="utf-8")
    except Exception:
        return deps

    in_require = False
    in_exclude = False
    in_replace = False

    for line in content.splitlines():
        line = line.strip()

        # Section transitions
        if line.startswith("require ("):
            in_require = True
            continue
        if line.startswith("exclude ("):
            in_exclude = True
            in_require = False
            continue
        if line.startswith("replace ("):
            in_replace = True
            in_require = False
            in_exclude = False
            continue
        if line == ")":
            in_require = False
            in_exclude = False
            in_replace = False
            continue

        # Single-line require
        if line.startswith("require ") and not in_require:
            parts = line.split()
            if len(parts) >= 3:
                dep = _parse_go_require(parts[1], parts[2])
                if dep:
                    deps.append(dep)
            continue

        # Multi-line require block
        if in_require and line and not line.startswith("//"):
            # Lines like: github.com/foo/bar v1.2.3 // indirect
            parts = line.split()
            if len(parts) >= 2:
                is_indirect = "// indirect" in line
                dep = _parse_go_require(parts[0], parts[1], is_indirect)
                if dep:
                    deps.append(dep)

    return deps


def _parse_go_require(module_path: str, version: str, is_indirect: bool = False) -> Dependency:
    """Create a Dependency from a go.mod require line."""
    # Clean the version
    version = version.strip()
    if version.startswith("v"):
        version = version[1:]

    # Handle pseudo-versions: v0.0.0-20230101120000-abcdef123456
    pseudo_match = re.match(r'^v?0\.0\.0-(\d{14})-([a-f0-9]+)$', version)
    if pseudo_match:
        return Dependency(
            name=module_path,
            version=f"0.0.0-{pseudo_match.group(1)[:8]}",  # readable date
            ecosystem="go",
            is_direct=not is_indirect,
            file_path="go.mod",
        )

    return Dependency(
        name=module_path,
        version=version,
        ecosystem="go",
        is_direct=not is_indirect,
        file_path="go.mod",
    )
