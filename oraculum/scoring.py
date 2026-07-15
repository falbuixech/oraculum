from __future__ import annotations

from oraculum.models import Finding, ScoringBreakdown

# Puntuacion base: todos los sistemas parten de 100 (postura perfecta).
BASE_SCORE = 100

# Limites de deduccion por severidad: evitan que una categoria individual
# (p.ej., muchos hallazgos "critical") arrastre la puntuacion a cero.
# Los valores se eligieron para que un sistema pueda empeorar gradualmente.
SEVERITY_CAPS: dict[str, int] = {
    "critical": 80,
    "high": 30,
    "medium": 18,
    "low": 8,
    "info": 0,
}


def compute_score_breakdown(findings: list[Finding]) -> ScoringBreakdown:
    """Calcula el desglose completo de puntuacion a partir de los hallazgos.

    Suma los puntos de penalizacion de cada Finding (solo fail/warn con puntos
    positivos), aplica los limites de deduccion por severidad (SEVERITY_CAPS),
    calcula la puntuacion final y asigna una etiqueta de calificacion.
    El uso de caps por severidad garantiza que el scoring sea equilibrado y
    que ninguna categoria pueda dominar el resultado global.

    Args:
        findings: Lista de hallazgos producidos por todos los checks ejecutados.

    Returns:
        ScoringBreakdown con deducciones brutas, caps, deducciones limitadas,
        total deducido, puntuacion final y etiqueta de calificacion.
    """
    deductions_by_severity = dict.fromkeys(SEVERITY_CAPS, 0)

    for finding in findings:
        if finding.status not in {"fail", "warn"}:
            continue
        if finding.points <= 0:
            continue
        if finding.severity not in deductions_by_severity:
            continue
        deductions_by_severity[finding.severity] += finding.points

    capped = {
        severity: min(total, SEVERITY_CAPS[severity])
        for severity, total in deductions_by_severity.items()
    }

    total_deduction = sum(capped.values())
    final_score = max(0, min(100, BASE_SCORE - total_deduction))
    rating = score_rating(final_score)
    rating_slug = score_rating_slug(final_score)

    return ScoringBreakdown(
        base_score=BASE_SCORE,
        deductions_by_severity=deductions_by_severity,
        caps_by_severity=dict(SEVERITY_CAPS),
        capped_deductions_by_severity=capped,
        total_deduction=total_deduction,
        final_score=final_score,
        rating_label=rating,
        rating_slug=rating_slug,
    )


def compute_score(findings: list[Finding]) -> int:
    """Calcula la puntuacion de seguridad simplificada (solo valor final).

    Convierte los hallazgos en un entero 0-100 aplicando el mismo algoritmo
    de compute_score_breakdown pero devolviendo solo el valor final.
    Util cuando solo se necesita la puntuacion sin el desglose detallado.

    Args:
        findings: Lista de hallazgos producidos por todos los checks ejecutados.

    Returns:
        Entero entre 0 (postura critica) y 100 (postura perfecta).
    """
    return compute_score_breakdown(findings).final_score


def score_rating(score: int) -> str:
    """Convierte una puntuacion numerica (0-100) en una etiqueta de calificacion.

    Las etiquetas siguen una escala progresiva: Excelente, Bueno, Aceptable,
    Debil, Deficiente y Critico. Los umbrales reflejan la gravedad relativa
    de la postura de seguridad.

    Args:
        score: Puntuacion entera entre 0 y 100.

    Returns:
        Etiqueta de calificacion en espanol como cadena de texto.
    """
    if score >= 90:
        return "Excelente"
    if score >= 75:
        return "Bueno"
    if score >= 60:
        return "Aceptable"
    if score >= 40:
        return "D\xe9bil"
    if score >= 20:
        return "Deficiente"
    return "Cr\xedtico"


def score_rating_slug(score: int) -> str:
    """Devuelve un slug sin tildes para usar en clases CSS (R01).

    Convierte la puntuacion numerica (0-100) en una cadena sin acentos
    que se usa como sufijo de clase CSS (p.ej., score-excelente, score-critico).
    Evita el uso de tildes en selectores CSS, que pueden causar problemas
    de compatibilidad en algunos navegadores y herramientas de build.

    Args:
        score: Puntuacion entera entre 0 y 100.

    Returns:
        Slug sin tildes: excelente, bueno, aceptable, debil, deficiente, critico.
    """
    if score >= 90:
        return "excelente"
    if score >= 75:
        return "bueno"
    if score >= 60:
        return "aceptable"
    if score >= 40:
        return "debil"
    if score >= 20:
        return "deficiente"
    return "critico"
