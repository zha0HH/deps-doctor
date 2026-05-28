"""JSON reporter for deps-doctor."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from deps_doctor.scanner import ScanResult


class JSONReporter:
    """Generate structured JSON output from scan results."""

    def render(self, result: ScanResult) -> str:
        data = {
            "meta": {
                "tool": "deps-doctor",
                "version": "0.1.0",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "duration_seconds": result.duration_seconds,
                **result.metadata,
            },
            "health": {
                "score": result.health_score,
                "grade": result.health_grade,
            },
            "summary": {
                "total_dependencies": result.total_deps,
                "outdated_count": result.outdated_count,
                "vulnerability_count": result.vulnerability_count,
                "license_issues": result.license_issues,
                "by_severity": result.by_severity,
            },
            "dependencies": [
                {
                    "name": d.name,
                    "version": d.version,
                    "latest_version": d.latest_version,
                    "ecosystem": d.ecosystem,
                    "license": d.license,
                    "is_direct": d.is_direct,
                    "is_dev": d.is_dev,
                    "file_path": d.file_path,
                }
                for d in result.dependencies
            ],
            "findings": [
                {
                    "dependency": f.dependency.name,
                    "version": f.dependency.version,
                    "ecosystem": f.dependency.ecosystem,
                    "severity": f.severity.value,
                    "category": f.category,
                    "title": f.title,
                    "description": f.description,
                    "recommendation": f.recommendation,
                    "cve_id": f.cve_id or None,
                    "cvss_score": f.cvss_score or None,
                }
                for f in result.findings
            ],
        }
        return json.dumps(data, indent=2, ensure_ascii=False)
