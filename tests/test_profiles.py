from __future__ import annotations

import pytest

from oraculum.models import Finding
from oraculum.profiles import apply_profile, available_profiles, get_profile


class TestAvailableProfiles:
    """Pruebas de listado de perfiles disponibles."""

    def test_returns_list_of_strings(self) -> None:
        profiles = available_profiles()
        assert isinstance(profiles, list)
        assert all(isinstance(p, str) for p in profiles)

    def test_includes_core_profiles(self) -> None:
        profiles = available_profiles()
        # Se esperan al menos workstation, server y minimal
        assert "minimal" in profiles
        assert "server" in profiles
        assert "workstation" in profiles

    def test_returns_sorted_profiles(self) -> None:
        profiles = available_profiles()
        assert profiles == sorted(profiles)


class TestGetProfile:
    """Pruebas de get_profile."""

    def test_returns_workstation_profile(self) -> None:
        spec = get_profile("workstation")
        assert spec.name == "workstation"
        assert "workstation" in spec.description.lower()

    def test_returns_server_profile(self) -> None:
        spec = get_profile("server")
        assert spec.name == "server"

    def test_returns_minimal_profile(self) -> None:
        spec = get_profile("minimal")
        assert spec.name == "minimal"
        assert len(spec.include_checks) > 0

    def test_defaults_to_workstation(self) -> None:
        spec = get_profile(None)
        assert spec.name == "workstation"

    def test_raises_on_unknown_profile(self) -> None:
        with pytest.raises(ValueError, match="Unknown profile"):
            get_profile("nonexistent")

    def test_handles_case_insensitively(self) -> None:
        spec = get_profile("WORKSTATION")
        assert spec.name == "workstation"

    def test_handles_whitespace(self) -> None:
        spec = get_profile("  server  ")
        assert spec.name == "server"


class TestApplyProfile:
    """Pruebas de apply_profile."""

    def test_preserves_pass_and_info_findings(self) -> None:
        findings = [
            Finding("c1", "Issue", "high", "pass", "network", "e", "r", 10),
            Finding("c2", "Info", "low", "info", "network", "e", "r", 5),
        ]
        result = apply_profile(findings, "workstation")
        # Los puntos de pass/info no se modifican porque apply_profile solo
        # ajusta findings con status fail o warn con points > 0
        assert result[0].points == 10
        assert result[1].points == 5

    def test_applies_category_multiplier(self) -> None:
        findings = [
            Finding("c1", "Network fail", "high", "fail", "network", "e", "r", 10),
        ]
        result = apply_profile(findings, "workstation")
        # workstation: network multiplier = 0.9, point_multiplier = 1.0
        # 10 * 1.0 * 0.9 = 9
        assert result[0].points == 9

    def test_server_profile_increases_network_penalties(self) -> None:
        findings = [
            Finding("c1", "Network issue", "medium", "fail", "network", "e", "r", 10),
        ]
        result = apply_profile(findings, "server")
        # server: network multiplier = 1.25, point_multiplier = 1.0
        # 10 * 1.0 * 1.25 = 12.5, round(12.5) = 12 (banker's rounding en Python)
        assert result[0].points == 12

    def test_points_never_below_one(self) -> None:
        findings = [
            Finding("c1", "Issue", "low", "fail", "network", "e", "r", 1),
        ]
        result = apply_profile(findings, "workstation")
        # 1 * 1.0 * 0.9 = 0.9, round to 1, luego max(1, 1) = 1
        assert result[0].points >= 1

    def test_unknown_category_uses_multiplier_1(self) -> None:
        findings = [
            Finding("c1", "Issue", "medium", "fail", "unknown_cat", "e", "r", 10),
        ]
        result = apply_profile(findings, "workstation")
        # unknown_cat no esta en category_multipliers, usa 1.0
        assert result[0].points == 10

    def test_returns_same_list_object(self) -> None:
        findings = [
            Finding("c1", "Issue", "high", "fail", "network", "e", "r", 10),
        ]
        result = apply_profile(findings, "workstation")
        assert result is findings

    def test_does_not_modify_zero_point_findings(self) -> None:
        findings = [
            Finding("c1", "Issue", "high", "fail", "network", "e", "r", 0),
        ]
        result = apply_profile(findings, "workstation")
        assert result[0].points == 0
