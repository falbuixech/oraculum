from __future__ import annotations

from oraculum.models import Finding
from oraculum.scoring import compute_score_breakdown, score_rating


class TestScoreRating:
    """Pruebas de la funcion score_rating."""

    def test_excelente(self) -> None:
        assert score_rating(90) == "Excelente"
        assert score_rating(100) == "Excelente"

    def test_bueno(self) -> None:
        assert score_rating(75) == "Bueno"
        assert score_rating(89) == "Bueno"

    def test_aceptable(self) -> None:
        assert score_rating(60) == "Aceptable"
        assert score_rating(74) == "Aceptable"

    def test_debil(self) -> None:
        assert score_rating(40) == "D\u00e9bil"
        assert score_rating(59) == "D\u00e9bil"

    def test_deficiente(self) -> None:
        assert score_rating(20) == "Deficiente"
        assert score_rating(39) == "Deficiente"

    def test_critico(self) -> None:
        assert score_rating(0) == "Cr\u00edtico"
        assert score_rating(19) == "Cr\u00edtico"


class TestComputeScoreBreakdown:
    """Pruebas de compute_score_breakdown con diversos conjuntos de findings."""

    def test_empty_findings_gives_perfect_score(self) -> None:
        result = compute_score_breakdown([])
        assert result.base_score == 100
        assert result.final_score == 100
        assert result.total_deduction == 0
        assert result.rating_label == "Excelente"

    def test_pass_findings_dont_deduct(self) -> None:
        findings = [
            Finding(
                check_id="ssh", title="SSH ok", severity="high",
                status="pass", category="ssh", evidence="ok",
                remediation="n/a", points=10,
            ),
        ]
        result = compute_score_breakdown(findings)
        assert result.final_score == 100
        assert result.total_deduction == 0

    def test_info_findings_dont_deduct(self) -> None:
        findings = [
            Finding(
                check_id="info", title="Info check", severity="low",
                status="info", category="system", evidence="info",
                remediation="n/a", points=5,
            ),
        ]
        result = compute_score_breakdown(findings)
        assert result.final_score == 100

    def test_fail_critical_deducts_and_caps(self) -> None:
        findings = [
            Finding(
                check_id="crit", title="Critical issue", severity="critical",
                status="fail", category="system", evidence="fail",
                remediation="fix", points=100,
            ),
        ]
        result = compute_score_breakdown(findings)
        # Cap de critical: 80 puntos maximo de deduccion
        assert result.capped_deductions_by_severity["critical"] == 80
        assert result.total_deduction == 80
        assert result.final_score == 20

    def test_multiple_severities_aggregate_correctly(self) -> None:
        findings = [
            Finding("c1", "Critical", "critical", "fail", "s", "e", "r", 50),
            Finding("c2", "High", "high", "warn", "s", "e", "r", 20),
            Finding("c3", "Medium", "medium", "fail", "s", "e", "r", 10),
            Finding("c4", "Low", "low", "warn", "s", "e", "r", 5),
        ]
        result = compute_score_breakdown(findings)
        # critical cap: min(50, 80) = 50
        # high cap: min(20, 30) = 20
        # medium cap: min(10, 18) = 10
        # low cap: min(5, 8) = 5
        assert result.total_deduction == 85
        assert result.final_score == 15
        assert result.rating_label == "Cr\u00edtico"

    def test_zero_point_findings_dont_deduct(self) -> None:
        findings = [
            Finding("c1", "Issue", "high", "fail", "s", "e", "r", 0),
        ]
        result = compute_score_breakdown(findings)
        assert result.total_deduction == 0
        assert result.final_score == 100

    def test_severity_caps_are_enforced(self) -> None:
        findings = [
            Finding("c1", "High1", "high", "fail", "s", "e", "r", 25),
            Finding("c2", "High2", "high", "fail", "s", "e", "r", 15),
        ]
        result = compute_score_breakdown(findings)
        # 25 + 15 = 40 bruto, cap de high = 30
        assert result.capped_deductions_by_severity["high"] == 30
        assert result.total_deduction == 30
        assert result.final_score == 70

    def test_score_clamps_to_zero(self) -> None:
        findings = [
            Finding("c1", "Critical", "critical", "fail", "s", "e", "r", 80),
            Finding("c2", "High", "high", "fail", "s", "e", "r", 30),
        ]
        result = compute_score_breakdown(findings)
        assert result.final_score == 0

    def test_score_clamps_to_hundred(self) -> None:
        findings = [
            Finding("c1", "Issue", "high", "pass", "s", "e", "r", 500),
        ]
        result = compute_score_breakdown(findings)
        assert result.final_score == 100
