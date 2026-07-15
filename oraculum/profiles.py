from __future__ import annotations

from dataclasses import dataclass, field

from oraculum.models import Finding


@dataclass(frozen=True, slots=True)
class ProfileSpec:
    """Especificacion de un perfil de escaneo: que checks incluir/excluir y
    como ponderar los puntos por categoria.

    Los perfiles adaptan la severidad de ORACULUM al contexto operativo.
    Un servidor expuesto a Internet necesita ser mas estricto que una
    workstation de escritorio. Los multiplicadores por categoria permiten
    dar mas peso a ciertas areas (network, firewall) segun el perfil.

    Atributos documentados via su propio docstring inline.
    """

    name: str
    description: str
    include_checks: list[str] = field(default_factory=list)
    exclude_checks: list[str] = field(default_factory=list)
    point_multiplier: float = 1.0
    category_multipliers: dict[str, float] = field(default_factory=dict)


PROFILE_REGISTRY: dict[str, ProfileSpec] = {
    "workstation": ProfileSpec(
        name="workstation",
        description="Balanced profile for daily-user workstations.",
        include_checks=[],
        exclude_checks=[],
        point_multiplier=1.0,
        category_multipliers={
            "network": 0.9,
            "filesystem": 1.0,
            "identity": 1.0,
            "authentication": 1.0,
        },
    ),
    "server": ProfileSpec(
        name="server",
        description="Stricter profile for internet-facing or production servers.",
        include_checks=[],
        exclude_checks=[],
        point_multiplier=1.0,
        category_multipliers={
            "network": 1.25,
            "firewall": 1.25,
            "authentication": 1.2,
            "identity": 1.15,
            "patching": 1.1,
        },
    ),
    "minimal": ProfileSpec(
        name="minimal",
        description="Minimal baseline profile with critical hardening checks only.",
        include_checks=["ssh", "firewall", "users", "auth"],
        exclude_checks=[],
        point_multiplier=0.95,
        category_multipliers={
            "network": 1.0,
            "authentication": 1.0,
            "identity": 1.0,
            "firewall": 1.1,
        },
    ),
}


def available_profiles() -> list[str]:
    """Devuelve los nombres de todos los perfiles de escaneo registrados.

    Returns:
        Lista ordenada alfabeticamente con los nombres de perfil disponibles.
    """
    return sorted(PROFILE_REGISTRY.keys())


def get_profile(name: str | None) -> ProfileSpec:
    """Obtiene la especificacion de un perfil por nombre.

    Si name es None o vacio, usa el perfil por defecto 'workstation'.
    El nombre se normaliza a minusculas y se recortan espacios.

    Args:
        name: Nombre del perfil (workstation, server, minimal) o None.

    Returns:
        ProfileSpec correspondiente al perfil solicitado.

    Raises:
        ValueError: Si el perfil no existe en PROFILE_REGISTRY.
    """
    key = (name or "workstation").strip().lower()
    profile = PROFILE_REGISTRY.get(key)
    if profile is None:
        raise ValueError(f"Unknown profile: {name}. Available: {', '.join(available_profiles())}")
    return profile


def apply_profile(findings: list[Finding], profile_name: str | None) -> list[Finding]:
    """Aplica los multiplicadores de perfil a los puntos de cada hallazgo.

    Recorre los hallazgos fail/warn con puntos positivos y multiplica sus
    puntos por el factor global del perfil y el factor especifico de la
    categoria, redondeando al entero mas cercano y asegurando al menos 1
    punto. Modifica los objetos Finding in-place.

    Args:
        findings: Lista de hallazgos a ajustar. Se modifica in-place.
        profile_name: Nombre del perfil a aplicar (workstation, server, minimal).

    Returns:
        La misma lista de findings (modificada in-place con puntos ajustados).
    """
    spec = get_profile(profile_name)

    for finding in findings:
        if finding.status not in {"fail", "warn"} or finding.points <= 0:
            continue

        category_mult = spec.category_multipliers.get(finding.category, 1.0)
        multiplier = spec.point_multiplier * category_mult
        adjusted = int(round(finding.points * multiplier))
        finding.points = max(1, adjusted)

    return findings
