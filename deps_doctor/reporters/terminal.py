"""Rich terminal reporter for deps-doctor."""

from __future__ import annotations

from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich import box

from deps_doctor.scanner import ScanResult, Severity

GRADE_COLORS = {"A": "bright_green", "B": "green", "C": "yellow", "D": "red", "F": "bright_red"}


class TerminalReporter:
    """Rich-powered terminal output for dependency health scans."""

    def __init__(self, console: Optional[Console] = None) -> None:
        self.console = console or Console()

    def create_progress(self) -> Progress:
        return Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=self.console)

    def render(self, result: ScanResult) -> None:
        self._render_header(result)
        self._render_summary(result)
        if result.findings:
            self._render_findings(result)
        else:
            self.console.print("\n[green]✓ All dependencies look healthy![/green]\n")
        self._render_recommendations(result)
        self.console.print()

    def _render_header(self, result: ScanResult) -> None:
        grade = result.health_grade
        score = result.health_score
        color = GRADE_COLORS.get(grade, "white")

        title = f"Deps Doctor  —  Health Score: [{color}]{score}/100 ({grade})[/{color}]"
        self.console.print()
        self.console.rule(f"[bold {color}]{title}[/bold {color}]")
        self.console.print()

    def _render_summary(self, result: ScanResult) -> None:
        table = Table(title="Scan Summary", box=box.SIMPLE_HEAVY)
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="white")

        table.add_row("Total dependencies", str(result.total_deps))
        table.add_row("Outdated packages", str(result.outdated_count))
        table.add_row("Vulnerabilities found", str(result.vulnerability_count))
        table.add_row("License issues", str(result.license_issues))
        table.add_row("Duration", f"{result.duration_seconds:.2f}s")

        by_sev = result.by_severity
        if by_sev:
            sev_parts = []
            for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]:
                count = by_sev.get(sev.value, 0)
                if count > 0:
                    sev_parts.append(f"[{Severity_colors()[sev]}]{sev.value}: {count}[/{Severity_colors()[sev]}]")
            table.add_row("By severity", "  ".join(sev_parts))

        self.console.print(table)
        self.console.print()

    def _render_findings(self, result: ScanResult) -> None:
        categories: dict[str, list] = {}
        for f in result.findings:
            categories.setdefault(f.category, []).append(f)

        cat_order = ["vulnerability", "outdated", "license", "compatibility"]
        cat_labels = {"vulnerability": "Vulnerabilities", "outdated": "Outdated Packages", "license": "License Issues", "compatibility": "Compatibility"}

        for cat in cat_order:
            if cat not in categories:
                continue
            cat_findings = categories[cat]
            self.console.rule(f"[bold]{cat_labels[cat]} ({len(cat_findings)})[/bold]")

            for f in cat_findings[:15]:
                sev_color = _sev_color(f.severity)
                icon = _sev_icon(f.severity)
                self.console.print(f"  {icon} [bold {sev_color}]{f.title}[/bold {sev_color}]")
                if f.description:
                    self.console.print(f"     [dim]{f.description}[/dim]")
                self.console.print(f"     [dim]→ {f.recommendation}[/dim]")
                if f.cve_id:
                    self.console.print(f"     [magenta]{f.cve_id}[/magenta] (CVSS: {f.cvss_score})")
                self.console.print()

    def _render_recommendations(self, result: ScanResult) -> None:
        if result.health_grade in ("D", "F"):
            self.console.print(Panel(
                "Critical health issues detected. Immediate action required:\n"
                "1. Upgrade packages with known CVEs first\n"
                "2. Update packages that are multiple major versions behind\n"
                "3. Review and resolve license conflicts",
                title="[bright_red]⚠ Urgent Actions[/bright_red]",
                border_style="red",
            ))
        elif result.health_grade == "C":
            self.console.print("[yellow]⚡ Several issues found. Review and address medium/high severity items.[/yellow]")


def _sev_color(sev: Severity) -> str:
    return {Severity.CRITICAL: "bright_red", Severity.HIGH: "red", Severity.MEDIUM: "yellow", Severity.LOW: "dim", Severity.INFO: "dim"}.get(sev, "white")


def _sev_icon(sev: Severity) -> str:
    return {Severity.CRITICAL: "🔴", Severity.HIGH: "🟠", Severity.MEDIUM: "🟡", Severity.LOW: "🔵", Severity.INFO: "⚪"}.get(sev, "•")


def Severity_colors() -> dict[Severity, str]:
    return {Severity.CRITICAL: "bright_red", Severity.HIGH: "red", Severity.MEDIUM: "yellow", Severity.LOW: "dim", Severity.INFO: "white"}
