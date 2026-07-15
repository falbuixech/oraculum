from __future__ import annotations

from oraculum.models import Finding, ScanReport, ScoringBreakdown


class TestFindingRoundtrip:
    """Pruebas de serializacion/deserializacion de Finding."""

    def test_to_dict_returns_all_fields(self) -> None:
        finding = Finding(
            check_id="ssh",
            title="Test finding",
            severity="high",
            status="fail",
            category="network",
            evidence="evidence text",
            remediation="fix it",
            points=10,
            references=["ref1", "ref2"],
        )
        result = finding.to_dict()
        assert result["check_id"] == "ssh"
        assert result["title"] == "Test finding"
        assert result["severity"] == "high"
        assert result["status"] == "fail"
        assert result["category"] == "network"
        assert result["evidence"] == "evidence text"
        assert result["remediation"] == "fix it"
        assert result["points"] == 10
        assert result["references"] == ["ref1", "ref2"]

    def test_from_dict_restores_all_fields(self) -> None:
        data = {
            "check_id": "firewall",
            "title": "Firewall activo",
            "severity": "info",
            "status": "pass",
            "category": "firewall",
            "evidence": "ufw active",
            "remediation": "Mantener firewall activo.",
            "points": 0,
            "references": [],
        }
        finding = Finding.from_dict(data)
        assert finding.check_id == "firewall"
        assert finding.title == "Firewall activo"
        assert finding.severity == "info"
        assert finding.status == "pass"
        assert finding.category == "firewall"
        assert finding.evidence == "ufw active"
        assert finding.remediation == "Mantener firewall activo."
        assert finding.points == 0
        assert finding.references == []

    def test_roundtrip_preserves_data(self) -> None:
        original = Finding(
            check_id="users",
            title="Root accounts",
            severity="critical",
            status="warn",
            category="identity",
            evidence="root, admin",
            remediation="Remove extra root accounts.",
            points=25,
            references=["http://example.com"],
        )
        restored = Finding.from_dict(original.to_dict())
        assert restored.check_id == original.check_id
        assert restored.title == original.title
        assert restored.severity == original.severity
        assert restored.status == original.status
        assert restored.category == original.category
        assert restored.evidence == original.evidence
        assert restored.remediation == original.remediation
        assert restored.points == original.points
        assert restored.references == original.references

    def test_from_dict_handles_missing_fields_with_defaults(self) -> None:
        finding = Finding.from_dict({})
        assert finding.check_id == "unknown"
        assert finding.title == "Untitled finding"
        assert finding.severity == "info"
        assert finding.status == "info"
        assert finding.category == "general"
        assert finding.evidence == ""
        assert finding.remediation == ""
        assert finding.points == 0
        assert finding.references == []

    def test_from_dict_handles_invalid_points(self) -> None:
        finding = Finding.from_dict({"check_id": "x", "title": "x", "severity": "low", "status": "info", "points": "notint"})
        assert finding.points == 0

    def test_from_dict_handles_nonlist_references(self) -> None:
        finding = Finding.from_dict({"references": "notalist"})
        assert finding.references == []


class TestScoringBreakdownRoundtrip:
    """Pruebas de serializacion/deserializacion de ScoringBreakdown."""

    def test_to_dict_returns_all_fields(self) -> None:
        scoring = ScoringBreakdown(
            base_score=100,
            deductions_by_severity={"critical": 10, "high": 5, "medium": 3, "low": 1, "info": 0},
            caps_by_severity={"critical": 80, "high": 30, "medium": 18, "low": 8, "info": 0},
            capped_deductions_by_severity={"critical": 10, "high": 5, "medium": 3, "low": 1, "info": 0},
            total_deduction=19,
            final_score=81,
            rating_label="Bueno",
            rating_slug="bueno",
        )
        result = scoring.to_dict()
        assert result["base_score"] == 100
        assert result["total_deduction"] == 19
        assert result["final_score"] == 81
        assert result["rating_label"] == "Bueno"

    def test_roundtrip_preserves_data(self) -> None:
        original = ScoringBreakdown(
            base_score=100,
            deductions_by_severity={"critical": 0, "high": 20, "medium": 5, "low": 2, "info": 0},
            caps_by_severity={"critical": 80, "high": 30, "medium": 18, "low": 8, "info": 0},
            capped_deductions_by_severity={"critical": 0, "high": 20, "medium": 5, "low": 2, "info": 0},
            total_deduction=27,
            final_score=73,
            rating_label="Aceptable",
            rating_slug="aceptable",
        )
        restored = ScoringBreakdown.from_dict(original.to_dict())
        assert restored.base_score == original.base_score
        assert restored.total_deduction == original.total_deduction
        assert restored.final_score == original.final_score
        assert restored.rating_label == original.rating_label
        assert restored.deductions_by_severity == original.deductions_by_severity
        assert restored.caps_by_severity == original.caps_by_severity
        assert restored.capped_deductions_by_severity == original.capped_deductions_by_severity

    def test_from_dict_uses_defaults_for_missing_fields(self) -> None:
        scoring = ScoringBreakdown.from_dict({})
        assert scoring.base_score == 100
        assert scoring.total_deduction == 0
        assert scoring.final_score == 100
        assert scoring.rating_label == "Excellent"


class TestScanReportRoundtrip:
    """Pruebas de serializacion/deserializacion de ScanReport."""

    def test_roundtrip_preserves_data(self, sample_report: ScanReport) -> None:
        restored = ScanReport.from_dict(sample_report.to_dict())
        assert restored.score == sample_report.score
        assert restored.rating == sample_report.rating
        assert restored.metadata.hostname == sample_report.metadata.hostname
        assert restored.metadata.platform_info == sample_report.metadata.platform_info
        assert len(restored.findings) == len(sample_report.findings)
        assert len(restored.selected_checks) == len(sample_report.selected_checks)
        assert restored.scoring is not None
        assert restored.scoring.final_score == sample_report.scoring.final_score

    def test_from_dict_handles_empty_data(self) -> None:
        report = ScanReport.from_dict({})
        assert report.score == 0
        assert report.rating == "Critical"
        assert report.findings == []
        assert report.selected_checks == []
        assert report.metadata.hostname == "unknown"
