from __future__ import annotations

from typing import Literal

from oraculum.models import Finding
from oraculum.utils import distro_id_like, is_linux, run_command

CHECK_ID = "updates"


def run() -> list[Finding]:
    """Verifica paquetes actualizables via apt (Debian/Ubuntu).

    Solo aplica en distribuciones basadas en Debian/Ubuntu. Ejecuta
    'apt list --upgradable' y clasifica el riesgo segun la cantidad de
    paquetes pendientes: 20+ = medium, 50+ = 10 puntos.

    Returns:
        Lista de Finding con el resultado de actualizaciones pendientes.
    """
    if not is_linux():
        return [
            Finding(
                check_id=CHECK_ID,
                title="Verificaci\u00f3n de actualizaciones no disponible en esta plataforma",
                severity="info",
                status="unsupported",
                category="patching",
                evidence="Las verificaciones de actualizaciones de paquetes son solo para Linux",
                remediation="Usar Windows Update o Actualizaci\u00f3n de Software en macOS para buscar actualizaciones.",
                points=0,
            )
        ]

    distro = distro_id_like()
    if not ({"debian", "ubuntu"} & distro):
        return [
            Finding(
                check_id=CHECK_ID,
                title="Verificaci\u00f3n de actualizaciones de paquetes no soportada en esta distribuci\u00f3n",
                severity="info",
                status="unsupported",
                category="patching",
                evidence=f"Identificadores de distribuci\u00f3n detectados: {', '.join(sorted(distro)) or 'desconocido'}",
                remediation="Usar las herramientas nativas del gestor de paquetes para verificar el estado de las actualizaciones.",
                points=0,
            )
        ]

    result = run_command(["apt", "list", "--upgradable"])
    if result.returncode != 0:
        return [
            Finding(
                check_id=CHECK_ID,
                title="No se pudieron enumerar los paquetes actualizables",
                severity="low",
                status="info",
                category="patching",
                evidence=result.stderr or "el comando apt fall\u00f3",
                remediation="Asegurar que apt est\u00e9 disponible y que los \u00edndices de paquetes sean legibles.",
                points=0,
            )
        ]

    lines = [line for line in result.stdout.splitlines() if line and not line.startswith("Listing")]
    pending = len(lines)
    if pending == 0:
        return [
            Finding(
                check_id=CHECK_ID,
                title="Sin actualizaciones de paquetes pendientes",
                severity="info",
                status="pass",
                category="patching",
                evidence="apt no informa de paquetes actualizables",
                remediation="Mantener una cadencia regular de parcheo.",
                points=0,
            )
        ]

    points = 10 if pending >= 50 else 8 if pending >= 20 else 5
    severity: Literal["medium", "low"] = "medium" if pending >= 20 else "low"
    sample = ", ".join(lines[:5])
    return [
        Finding(
            check_id=CHECK_ID,
            title="Actualizaciones de paquetes pendientes detectadas",
            severity=severity,
            status="warn",
            category="patching",
            evidence=f"{pending} paquete(s) actualizable(s). Muestra: {sample}",
            remediation="Ejecutar apt update && apt upgrade en una ventana de mantenimiento validada.",
            points=points,
        )
    ]
