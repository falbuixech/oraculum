from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from oraculum.models import Finding, ScanReport


@dataclass(slots=True)
class ComparisonResult:
    """Resultado de comparar dos informes de escaneo de ORACULUM.

    Contiene las puntuaciones antes/despues, el delta de cambio, y las
    listas de riesgos nuevos y resueltos. Permite cuantificar si la postura
    de seguridad mejoro o empeoro entre dos escaneos.
    """

    before_score: int
    after_score: int
    score_delta: int
    new_risks: list[Finding]
    resolved_risks: list[Finding]


def load_report(path: Path) -> ScanReport:
    """Carga un informe de escaneo desde un archivo JSON.

    Args:
        path: Ruta al archivo .json generado por ORACULUM.

    Returns:
        ScanReport reconstruido desde el JSON.

    Raises:
        ValueError: Si el contenido no es un diccionario JSON valido.
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Invalid report format in {path}")
    return ScanReport.from_dict(data)


def compare_reports(before: ScanReport, after: ScanReport) -> ComparisonResult:
    """Compara dos informes de escaneo y detecta riesgos nuevos y resueltos.

    Identifica los hallazgos (fail/warn) que aparecieron y desaparecieron
    entre ambos escaneos usando la clave compuesta check_id+titulo+severidad
    +categoria. Esto permite medir el progreso de remediacion.

    Args:
        before: Informe del escaneo anterior (referencia).
        after: Informe del escaneo posterior (actual).

    Returns:
        ComparisonResult con el delta de puntuacion y los riesgos nuevos y
        resueltos ordenados por clave.
    """
    before_risks = _risk_map(before.findings)
    after_risks = _risk_map(after.findings)

    new_keys = set(after_risks.keys()) - set(before_risks.keys())
    resolved_keys = set(before_risks.keys()) - set(after_risks.keys())

    new_risks = [after_risks[key] for key in sorted(new_keys)]
    resolved_risks = [before_risks[key] for key in sorted(resolved_keys)]

    return ComparisonResult(
        before_score=before.score,
        after_score=after.score,
        score_delta=after.score - before.score,
        new_risks=new_risks,
        resolved_risks=resolved_risks,
    )


def _risk_map(findings: list[Finding]) -> dict[str, Finding]:
    """Construye un indice de riesgos activos (fail/warn) por clave compuesta.

    Cada entrada se indexa por check_id|titulo|severidad|categoria para
    permitir la comparacion determinista entre dos listas de hallazgos.
    Solo se incluyen hallazgos con status fail o warn, que son los que
    representan riesgos reales que requieren accion.

    Args:
        findings: Lista completa de hallazgos de un escaneo.

    Returns:
        Diccionario que mapea clave compuesta a Finding (solo fail/warn).
    """
    result: dict[str, Finding] = {}
    for finding in findings:
        if finding.status not in {"fail", "warn"}:
            continue
        key = f"{finding.check_id}|{finding.title}|{finding.severity}|{finding.category}"
        result[key] = finding
    return result
