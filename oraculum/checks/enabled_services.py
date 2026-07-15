from __future__ import annotations

from oraculum.models import Finding
from oraculum.utils import is_linux, run_command

CHECK_ID = "enabled_services"
RISKY_SERVICE_NAMES = {
    "telnet",
    "vsftpd",
    "proftpd",
    "rsh",
    "rlogin",
    "rexec",
    "xinetd",
}


def run() -> list[Finding]:
    """Ejecuta verificacion de servicios systemd habilitados.

    Solo aplica en Linux con systemd. Enumera los servicios habilitados,
    alerta si hay mas de 80 (superficie de ataque amplia) y senala servicios
    heredados riesgosos (telnet, ftp, rsh, etc.).

    Returns:
        Lista de Finding con el inventario y las alertas detectadas.
    """
    if not is_linux():
        return [
            Finding(
                check_id=CHECK_ID,
                title="Verificaci\u00f3n de servicios habilitados no disponible en esta plataforma",
                severity="info",
                status="unsupported",
                category="services",
                evidence="La enumeraci\u00f3n de servicios systemd es solo para Linux",
                remediation="Usar sc query en Windows o launchctl en macOS para el inventario de servicios.",
                points=0,
            )
        ]

    result = run_command(["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-legend"])
    if result.returncode != 0:
        return [
            Finding(
                check_id=CHECK_ID,
                title="No se pudieron enumerar los servicios habilitados",
                severity="low",
                status="info",
                category="services",
                evidence=result.stderr or "comando systemctl no disponible",
                remediation="Ejecutar en un host systemd o recopilar los servicios habilitados manualmente.",
                points=0,
            )
        ]

    services = _extract_services(result.stdout)
    risky = [svc for svc in services if any(flag in svc for flag in RISKY_SERVICE_NAMES)]

    findings = [
        Finding(
            check_id=CHECK_ID,
            title="Inventario de servicios habilitados",
            severity="info",
            status="info",
            category="services",
            evidence=f"{len(services)} servicios habilitados detectados. Muestra: {', '.join(services[:8])}",
            remediation="Mantener los servicios de inicio m\u00ednimos y alineados con el rol del sistema.",
            points=0,
        )
    ]

    if len(services) >= 80:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Gran cantidad de servicios habilitados",
                severity="medium",
                status="warn",
                category="services",
                evidence=f"{len(services)} servicios habilitados al arranque",
                remediation="Deshabilitar servicios innecesarios para reducir la superficie de ataque.",
                points=8,
            )
        )

    if risky:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Servicios heredados potencialmente riesgosos habilitados",
                severity="high",
                status="fail",
                category="services",
                evidence=f"Servicios heredados habilitados: {', '.join(risky[:8])}",
                remediation="Deshabilitar o reemplazar servicios remotos heredados con alternativas reforzadas.",
                points=15,
            )
        )

    return findings


def _extract_services(output: str) -> list[str]:
    """Extrae nombres de servicios de la salida de systemctl list-unit-files.

    Args:
        output: Salida de systemctl list-unit-files --type=service.

    Returns:
        Lista de nombres de servicio con extension .service.
    """
    names: list[str] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        name = line.split()[0]
        if name.endswith(".service"):
            names.append(name)
    return names
