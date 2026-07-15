from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from oraculum.models import Finding, ScanMetadata, ScanReport, ScoringBreakdown


@pytest.fixture
def sample_finding() -> Finding:
    """Finding de ejemplo para tests."""
    return Finding(
        check_id="ssh",
        title="SSH root login deshabilitado",
        severity="high",
        status="pass",
        category="ssh",
        evidence="PermitRootLogin no",
        remediation="Deshabilitar root login en SSH.",
        points=5,
        references=["https://example.com/ssh-hardening"],
    )


@pytest.fixture
def sample_report(sample_finding: Finding) -> ScanReport:
    """ScanReport de ejemplo con un finding y scoring."""
    scoring = ScoringBreakdown(
        base_score=100,
        deductions_by_severity={"critical": 0, "high": 5, "medium": 0, "low": 0, "info": 0},
        caps_by_severity={"critical": 80, "high": 30, "medium": 18, "low": 8, "info": 0},
        capped_deductions_by_severity={"critical": 0, "high": 5, "medium": 0, "low": 0, "info": 0},
        total_deduction=5,
        final_score=95,
        rating_label="Excelente",
        rating_slug="excelente",
    )
    metadata = ScanMetadata(
        hostname="test-host",
        platform_info="TestOS 1.0",
        duration_seconds=1.5,
        scan_profile="workstation",
    )
    return ScanReport(
        metadata=metadata,
        selected_checks=["ssh", "firewall"],
        findings=[sample_finding],
        score=95,
        rating="Excelente",
        rating_slug="excelente",
        scoring=scoring,
    )


@pytest.fixture
def tmp_inventory_dir() -> Path:
    """Directorio temporal para inventario de tests."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)
