"""CLI entry point for deps-doctor."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import click
from rich.console import Console

from deps_doctor import __version__
from deps_doctor.config import Config
from deps_doctor.scanner import Scanner, compute_health_score
from deps_doctor.reporters.terminal import TerminalReporter
from deps_doctor.reporters.json_reporter import JSONReporter
from deps_doctor.reporters.markdown import MarkdownReporter

console = Console()


@click.group()
@click.version_option(version=__version__, prog_name="deps-doctor")
@click.pass_context
def main(ctx: click.Context) -> None:
    """deps-doctor — Dependency health diagnostics.

    Scan dependency files for outdated packages, vulnerabilities,
    license conflicts, and supply chain risks.
    """
    ctx.ensure_object(dict)


@main.command()
@click.option("--path", "-p", default=".", help="Project directory to scan.")
@click.option("--ecosystem", "-e", default="all",
              type=click.Choice(["python", "node", "go", "rust", "docker", "all"]),
              help="Ecosystem to scan.")
@click.option("--format", "-f", "output_format", default="terminal",
              type=click.Choice(["terminal", "json", "markdown"]),
              help="Output format.")
@click.option("--output", "-o", "output_file", default=None, help="Write report to file.")
@click.option("--fail-on", default=None,
              type=click.Choice(["critical", "high", "medium", "low"]),
              help="Exit non-zero if findings at this severity or higher exist.")
@click.option("--offline", is_flag=True, help="Run without network calls (use cache only).")
@click.option("--check", "-c", "checks", default="all",
              help="Checks to run: outdated,vulnerabilities,licenses,compatibility,all")
def check(
    path: str,
    ecosystem: str,
    output_format: str,
    output_file: Optional[str],
    fail_on: Optional[str],
    offline: bool,
    checks: str,
) -> None:
    """Run a full dependency health check."""
    cfg = Config()

    if offline:
        console.print("[dim]Running in offline mode — using cached data and built-in database.[/dim]")

    ecosystems = None if ecosystem == "all" else [ecosystem]
    check_list = None if checks == "all" else [c.strip() for c in checks.split(",") if c.strip()]

    scanner = Scanner(cfg, path)
    result = scanner.scan(ecosystems=ecosystems, checks=check_list, offline=offline)

    output = ""
    if output_format == "terminal":
        TerminalReporter(console).render(result)
    elif output_format == "json":
        output = JSONReporter().render(result)
    elif output_format == "markdown":
        output = MarkdownReporter().render(result)

    if output and output_format != "terminal":
        if output_file:
            Path(output_file).write_text(output, encoding="utf-8")
            console.print(f"[green]Report written to {output_file}[/green]")
        else:
            console.print(output)

    if fail_on:
        sev_levels = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        threshold = sev_levels.get(fail_on, 0)
        has_issues = any(
            sev_levels.get(f.severity.value, 0) >= threshold
            for f in result.findings
        )
        if has_issues:
            sys.exit(1)


@main.command()
@click.option("--path", "-p", default=".", help="Project directory.")
@click.option("--ecosystem", "-e", default="all",
              type=click.Choice(["python", "node", "go", "rust", "docker", "all"]))
@click.option("--offline", is_flag=True)
def outdated(path: str, ecosystem: str, offline: bool) -> None:
    """Check for outdated packages only."""
    cfg = Config()
    ecosystems = None if ecosystem == "all" else [ecosystem]
    scanner = Scanner(cfg, path)
    result = scanner.scan(ecosystems=ecosystems, checks=["outdated"], offline=offline)
    TerminalReporter(console).render(result)


@main.command()
@click.option("--path", "-p", default=".", help="Project directory.")
@click.option("--ecosystem", "-e", default="all",
              type=click.Choice(["python", "node", "go", "rust", "docker", "all"]))
def vulns(path: str, ecosystem: str) -> None:
    """Check for known vulnerabilities only."""
    cfg = Config()
    ecosystems = None if ecosystem == "all" else [ecosystem]
    scanner = Scanner(cfg, path)
    result = scanner.scan(ecosystems=ecosystems, checks=["vulnerabilities"])
    TerminalReporter(console).render(result)


@main.command()
@click.option("--path", "-p", default=".", help="Project directory.")
@click.option("--ecosystem", "-e", default="all",
              type=click.Choice(["python", "node", "go", "rust", "docker", "all"]))
def licenses(path: str, ecosystem: str) -> None:
    """Run license audit only."""
    cfg = Config()
    ecosystems = None if ecosystem == "all" else [ecosystem]
    scanner = Scanner(cfg, path)
    result = scanner.scan(ecosystems=ecosystems, checks=["licenses", "compatibility"])
    TerminalReporter(console).render(result)


@main.command()
def init() -> None:
    """Generate a .deps-doctor.yml configuration file."""
    cfg = Config()
    cfg.generate_default()
    console.print("[green]✓[/green] Created [cyan].deps-doctor.yml[/cyan]")
    console.print("[dim]Edit this file to configure allowed/blocked licenses, severity thresholds, and more.[/dim]")


@main.command()
@click.argument("package")
@click.option("--ecosystem", "-e", default="python",
              type=click.Choice(["python", "node", "go", "rust"]))
def info(package: str, ecosystem: str) -> None:
    """Show detailed information about a specific package."""
    from deps_doctor.checkers.outdated import OutdatedChecker
    from deps_doctor.checkers.vulnerabilities import VulnerabilityChecker
    from deps_doctor.checkers.licenses import LicenseChecker
    from deps_doctor.database import VulnerabilityDatabase
    from deps_doctor.scanner import Dependency

    cfg = Config()
    dep = Dependency(name=package, version="unknown", ecosystem=ecosystem)

    console.print(f"\n[bold cyan]Package: {package}[/bold cyan]")
    console.print(f"Ecosystem: {ecosystem}")
    console.print("─" * 40)

    # Latest version
    checker = OutdatedChecker(cfg)
    latest = checker._get_latest_version(ecosystem, package)
    if latest:
        console.print(f"[green]Latest version:[/green] {latest}")

    # License
    lc = LicenseChecker(cfg)
    license_name = lc._detect_license(dep)
    console.print(f"[green]License:[/green] {license_name}")

    # Built-in vulnerabilities
    db = VulnerabilityDatabase()
    vulns = db.lookup_builtin(package, ecosystem, "0.0.0")
    if vulns:
        console.print(f"\n[yellow]Known CVEs (built-in database):[/yellow]")
        for v in vulns:
            console.print(f"  [red]{v['id']}[/red] - {v['summary'][:100]}")
            console.print(f"    Fixed in: {v['fixed']}")
    else:
        console.print("\n[dim]No built-in vulnerability data for this package.[/dim]")

    console.print()


if __name__ == "__main__":
    main()
