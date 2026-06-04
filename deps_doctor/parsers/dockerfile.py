"""Parse Dockerfiles for base image dependencies."""

from __future__ import annotations

import re
from pathlib import Path

from deps_doctor.scanner import Dependency


def parse_dockerfile(project_root: str = ".") -> list[Dependency]:
    """Parse Dockerfile(s) for base image dependencies.

    Extracts FROM instructions, handles multi-stage builds, ARG for versions,
    and flags :latest tag usage.
    """
    deps: list[Dependency] = []
    root = Path(project_root)

    dockerfiles = list(root.glob("**/Dockerfile*"))
    # Filter out node_modules, .git, etc.
    dockerfiles = [d for d in dockerfiles if "node_modules" not in str(d) and ".git" not in str(d)]

    for df in dockerfiles:
        deps.extend(_parse_single_dockerfile(df, root))

    return deps


def _parse_single_dockerfile(filepath: Path, root: Path) -> list[Dependency]:
    """Parse a single Dockerfile."""
    deps: list[Dependency] = []
    try:
        content = filepath.read_text(encoding="utf-8")
    except Exception:
        return deps

    # Track ARG variables for version substitution
    args: dict[str, str] = {}

    for line in content.splitlines():
        line = line.strip()

        # Skip comments and blank lines
        if not line or line.startswith("#"):
            continue

        # Track ARG definitions
        arg_match = re.match(r'^ARG\s+(\w+)=(.+)', line, re.IGNORECASE)
        if arg_match:
            args[arg_match.group(1)] = arg_match.group(2).strip('"').strip("'")
            continue

        # FROM instruction
        from_match = re.match(r'^FROM\s+(.+?)(?:\s+AS\s+(\w+))?\s*$', line, re.IGNORECASE)
        if not from_match:
            from_match = re.match(r'^FROM\s+(.+?)(?:\s+as\s+(\w+))?\s*$', line)

        if from_match:
            image_ref = from_match.group(1).strip()
            stage_name = from_match.group(2)

            # Resolve ARG references
            for arg_name, arg_value in args.items():
                image_ref = image_ref.replace(f"${{{arg_name}}}", arg_value)
                image_ref = image_ref.replace(f"${arg_name}", arg_value)

            # Handle --platform flag
            if "--platform" in image_ref:
                image_ref = image_ref.split("--platform")[0].strip()
                # Re-parse after platform flag removal
                pass

            # Split image name and tag
            parts = image_ref.split(":")
            image_name = parts[0]
            tag = parts[1] if len(parts) > 1 else "latest"

            # Handle special images
            if image_name.lower() == "scratch":
                continue

            deps.append(Dependency(
                name=image_name,
                version=tag,
                ecosystem="docker",
                file_path=str(filepath.relative_to(root)),
            ))

            # Warn about :latest tag
            if tag == "latest":
                deps.append(Dependency(
                    name=image_name,
                    version="latest",
                    ecosystem="docker",
                    file_path=str(filepath.relative_to(root)),
                    spec="WARNING: using :latest tag — non-reproducible builds",
                ))

    return deps
