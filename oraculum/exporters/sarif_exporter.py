from __future__ import annotations

import json
import re
from collections import OrderedDict

from oraculum import __version__
from oraculum.models import Finding, ScanReport


def to_sarif(report: ScanReport, pretty: bool = True) -> str:
    """Convierte un ScanReport al formato SARIF v2.1.0.

    SARIF (Static Analysis Results Interchange Format) es un estandar
    OASIS para interoperabilidad de herramientas de analisis. Genera
    reglas a partir de los hallazgos unicos y resultados con nivel de
    severidad mapeado (error/warning/note) segun el estado del Finding.

    Args:
        report: Informe de escaneo completo.
        pretty: Si True, formatea el JSON con indentacion.

    Returns:
        Cadena JSON en formato SARIF 2.1.0.
    """
    rules: OrderedDict[str, dict[str, object]] = OrderedDict()
    results: list[dict[str, object]] = []

    for finding in report.findings:
        rule_id = _rule_id(finding)
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {
                    "text": f"{finding.title}. Categor\u00eda: {finding.category}. Estado: {finding.status}."
                },
                "defaultConfiguration": {"level": _sarif_level(finding)},
                "properties": {
                    "check_id": finding.check_id,
                    "category": finding.category,
                    "severity": finding.severity,
                },
            }

        message = (
            f"{finding.title}. "
            f"Evidencia: {finding.evidence}. "
            f"Correcci\u00f3n: {finding.remediation}"
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(finding),
                "message": {"text": message},
                "properties": {
                    "status": finding.status,
                    "severity": finding.severity,
                    "category": finding.category,
                    "points": finding.points,
                    "check_id": finding.check_id,
                },
            }
        )

    payload = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ORACULUM",
                        "version": __version__,
                        "informationUri": "https://github.com/falbuixech/oraculum",
                        "rules": list(rules.values()),
                    }
                },
                "automationDetails": {
                    "id": f"oraculum/{report.metadata.hostname}/{report.metadata.scanned_at}"
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "score": report.score,
                            "rating": report.rating,
                            "hostname": report.metadata.hostname,
                            "platform": report.metadata.platform_info,
                            "scan_profile": report.metadata.scan_profile,
                            "duration_seconds": report.metadata.duration_seconds,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }

    if pretty:
        return json.dumps(payload, indent=2)
    return json.dumps(payload)


def _rule_id(finding: Finding) -> str:
    """Genera un ID de regla SARIF unico a partir de un Finding.

    Combina el check_id con una version slugificada del titulo.

    Args:
        finding: Hallazgo del que derivar el ID de regla.

    Returns:
        ID de regla en formato 'check_id.titulo-slugificado'.
    """
    slug = re.sub(r"[^a-z0-9]+", "-", finding.title.lower()).strip("-")
    if not slug:
        slug = "finding"
    return f"{finding.check_id}.{slug}"


def _sarif_level(finding: Finding) -> str:
    """Mapea la severidad y estado de un Finding a nivel SARIF.

    La correspondencia es:
    - fail + critical/high = error
    - fail + medium = warning
    - warn = warning
    - resto = note

    Args:
        finding: Hallazgo del que derivar el nivel SARIF.

    Returns:
        'error', 'warning' o 'note' segun la severidad y estado.
    """
    if finding.status == "fail":
        if finding.severity in {"critical", "high"}:
            return "error"
        if finding.severity == "medium":
            return "warning"
        return "note"
    if finding.status == "warn":
        return "warning"
    return "note"
