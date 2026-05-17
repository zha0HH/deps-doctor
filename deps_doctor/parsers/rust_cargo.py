"""Parse Rust dependency files: Cargo.toml."""

from __future__ import annotations

import re
from pathlib import Path

from deps_doctor.scanner import Dependency


def parse_cargo_toml(project_root: str = ".") -> list[Dependency]:
    """Parse Cargo.toml for Rust dependencies.

    Handles [dependencies], [dev-dependencies], [build-dependencies],
    workspace dependencies, git/path dependencies, and version operators.
    """
    deps: list[Dependency] = []
    root = Path(project_root)

    cargo_file = root / "Cargo.toml"
    if not cargo_file.exists():
        return deps

    try:
        content = cargo_file.read_text(encoding="utf-8")
    except Exception:
        return deps

    sections = {
        "[dependencies]": ("deps", False),
        "[dev-dependencies]": ("dev-deps", True),
        "[build-dependencies]": ("build-deps", False),
    }

    current_section: str = ""
    for line in content.splitlines():
        line = line.strip()

        # Skip comments and empty lines
        if not line or line.startswith("#"):
            continue

        # Section header
        for header, (section_type, _) in sections.items():
            if line == header or line.startswith(header):
                current_section = section_type
                break

        # End of section
        if line.startswith("[") and current_section:
            current_section = ""

        # Parse dependency line
        if current_section and "=" in line:
            is_dev = "dev" in current_section
            dep = _parse_cargo_dep_line(line, is_dev)
            if dep:
                deps.append(dep)

    return deps


def _parse_cargo_dep_line(line: str, is_dev: bool = False) -> Dependency | None:
    """Parse a single dependency line from Cargo.toml."""
    # Simple format: package = "1.0.0"
    match = re.match(r'^([a-zA-Z0-9_\-]+)\s*=\s*"(.*)"', line)
    if not match:
        return None

    name = match.group(1)
    value = match.group(2)

    # Check for git dependency
    if value.startswith("git"):
        return Dependency(
            name=name,
            version="git",
            ecosystem="rust",
            is_dev=is_dev,
            file_path="Cargo.toml",
        )

    # Check for path dependency
    if value.startswith(".") or value.startswith("/") or value.startswith(".."):
        return Dependency(
            name=name,
            version="local",
            ecosystem="rust",
            is_dev=is_dev,
            file_path="Cargo.toml",
        )

    # Check for workspace dependency
    if value.strip() == "true" or value.strip() == "workspace":
        return Dependency(
            name=name,
            version="workspace",
            ecosystem="rust",
            is_dev=is_dev,
            file_path="Cargo.toml",
        )

    # Version string with possible operators
    version = value.lstrip("^~>=<!=* ").strip()
    return Dependency(
        name=name,
        version=version,
        spec=value,
        ecosystem="rust",
        is_dev=is_dev,
        file_path="Cargo.toml",
    )
