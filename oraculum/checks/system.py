from __future__ import annotations

import platform

from oraculum.models import Finding
from oraculum.utils import detect_platform, hostname, is_linux, run_command

CHECK_ID = "system"


def run() -> list[Finding]:
    """Recopila informacion del sistema: hostname, plataforma, kernel y uptime.

    En Linux detecta versiones de kernel antiguas (<5) y reporta el uptime
    del sistema para correlacionar con la estrategia de parcheo. En otros
    SO solo recopila metadatos informativos.

    Returns:
        Lista de Finding con metadatos del sistema y alertas de kernel antiguo.
    """
    findings: list[Finding] = []
    host = hostname()
    current_platform = detect_platform()
    kernel = platform.release() if is_linux() else platform.version()
    arch = platform.machine() or "unknown"

    findings.append(
        Finding(
            check_id=CHECK_ID,
            title="Informaci\u00f3n del sistema recopilada",
            severity="info",
            status="info",
            category="system",
            evidence=f"host={host}, platform={current_platform}, kernel={kernel}, arch={arch}",
            remediation="Usar este inventario como metadatos de referencia para evidencias de auditor\u00eda.",
            points=0,
        )
    )

    if is_linux():
        kernel_major = _major_from_kernel(kernel)
        if kernel_major is not None and kernel_major < 5:
            findings.append(
                Finding(
                    check_id=CHECK_ID,
                    title="Rama del kernel Linux heredada detectada",
                    severity="medium",
                    status="warn",
                    category="system",
                    evidence=f"Kernel en ejecuci\u00f3n: {kernel}",
                    remediation="Planificar actualizaci\u00f3n a un kernel con soporte actual de su distribuci\u00f3n.",
                    points=8,
                )
            )
        else:
            findings.append(
                Finding(
                    check_id=CHECK_ID,
                    title="La rama del kernel Linux parece moderna",
                    severity="info",
                    status="pass",
                    category="system",
                    evidence=f"Kernel en ejecuci\u00f3n: {kernel}",
                    remediation="Mantener una cadencia regular de actualizaciones del kernel y de seguridad.",
                    points=0,
                )
            )
    else:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Verificaci\u00f3n de versi\u00f3n del kernel no aplicable",
                severity="info",
                status="info",
                category="system",
                evidence=f"Plataforma no Linux detectada: {platform.system()}",
                remediation="Las verificaciones de versi\u00f3n del kernel son espec\u00edficas de Linux.",
                points=0,
            )
        )

    if is_linux():
        uptime = run_command(["uptime", "-p"])
        if uptime.returncode == 0 and uptime.stdout:
            findings.append(
                Finding(
                    check_id=CHECK_ID,
                    title="Tiempo de actividad del sistema capturado",
                    severity="info",
                    status="info",
                    category="system",
                    evidence=uptime.stdout,
                    remediation="Correlacionar tiempos de actividad largos con la estrategia de parcheo y reinicio.",
                    points=0,
                )
            )

    return findings


def _major_from_kernel(kernel: str) -> int | None:
    """Extrae el numero mayor de version de la cadena del kernel Linux.

    Args:
        kernel: Cadena de version del kernel (ej. '5.15.0-91-generic').

    Returns:
        Entero con la version mayor (ej. 5) o None si no es parseable.
    """
    first = kernel.split(".", 1)[0]
    if first.isdigit():
        return int(first)
    return None
