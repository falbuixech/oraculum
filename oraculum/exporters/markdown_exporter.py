from __future__ import annotations

from collections import Counter

from oraculum.models import ScanReport


def to_markdown(report: ScanReport) -> str:
    """Genera un informe en formato Markdown a partir de un ScanReport.

    Incluye metadatos del escaneo, resumen de estados (pass/fail/warn),
    principales correcciones, y la lista completa de hallazgos con
    severidad, evidencia y remediacion.

    Args:
        report: Informe de escaneo completo.

    Returns:
        Cadena Markdown lista para renderizar o guardar como .md.
    """
    counts = Counter(f.status for f in report.findings)

    lines: list[str] = []
    lines.append("# ORACULUM - Informe de Auditor\u00eda de Seguridad")
    lines.append("")
    lines.append(f"- Nombre de host: `{report.metadata.hostname}`")
    lines.append(f"- Plataforma: `{report.metadata.platform_info}`")
    lines.append(f"- Analizado (UTC): `{report.metadata.scanned_at}`")
    if report.metadata.duration_seconds is not None:
        lines.append(f"- Duraci\u00f3n: `{report.metadata.duration_seconds:.3f}s`")
    lines.append(f"- Verificaciones: `{', '.join(report.selected_checks)}`")
    lines.append(f"- Puntuaci\u00f3n: **{report.score}/100** ({report.rating})")
    lines.append("")
    lines.append("## Resumen")
    lines.append("")
    lines.append(f"- Aprobado: {counts.get('pass', 0)}")
    lines.append(f"- Fallido: {counts.get('fail', 0)}")
    lines.append(f"- Advertencia: {counts.get('warn', 0)}")
    lines.append(f"- Info: {counts.get('info', 0)}")
    lines.append(f"- No soportado: {counts.get('unsupported', 0)}")
    lines.append("")
    lines.append("## Principales Correcciones")
    lines.append("")
    for remediation in _top_remediations(report, limit=10):
        lines.append(f"- {remediation}")
    lines.append("")
    lines.append("## Hallazgos")
    lines.append("")

    for finding in report.findings:
        lines.append(f"### [{finding.check_id}] {finding.title}")
        lines.append(f"- Severidad: `{finding.severity}`")
        lines.append(f"- Estado: `{finding.status}`")
        lines.append(f"- Categor\u00eda: `{finding.category}`")
        lines.append(f"- Puntos: `{finding.points}`")
        lines.append(f"- Evidencia: {finding.evidence}")
        lines.append(f"- Correcci\u00f3n: {finding.remediation}")
        if finding.references:
            refs = ", ".join(finding.references)
            lines.append(f"- Referencias: {refs}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _top_remediations(report: ScanReport, limit: int) -> list[str]:
    """Extrae las principales correcciones unicas del informe.

    Ordena los hallazgos fail/warn por severidad y puntos, deduplica
    remediaciones identicas y devuelve hasta 'limit' elementos.

    Args:
        report: Informe de escaneo completo.
        limit: Numero maximo de remediaciones a devolver.

    Returns:
        Lista de cadenas con correcciones unicas ordenadas por prioridad.
    """
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    status_rank = {"fail": 0, "warn": 1, "pass": 2, "info": 3, "unsupported": 4}
    risky = [f for f in report.findings if f.status in {"fail", "warn"}]
    risky = sorted(
        risky,
        key=lambda finding: (
            status_rank.get(finding.status, 99),
            severity_rank.get(finding.severity, 99),
            -finding.points,
            finding.check_id,
        ),
    )

    seen: set[str] = set()
    output: list[str] = []
    for finding in risky:
        text = finding.remediation.strip()
        if not text or text in seen:
            continue
        seen.add(text)
        output.append(text)
        if len(output) >= limit:
            break
    if output:
        return output
    return ["No se requiere correcci\u00f3n inmediata seg\u00fan los hallazgos actuales."]
