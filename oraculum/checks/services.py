from __future__ import annotations

from typing import TypedDict

from oraculum.models import Finding
from oraculum.utils import is_linux, run_command

CHECK_ID = "services"
SENSITIVE_PORTS = {
    21: "FTP",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    111: "RPCBind",
    139: "NetBIOS",
    445: "SMB",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
}


class Listener(TypedDict):
    addr: str
    port: int


def run() -> list[Finding]:
    """Verifica servicios de red en escucha usando ss -lntup.

    Solo aplica en Linux. Ademas de contar oyentes expuestos, cruza los
    puertos con SENSITIVE_PORTS (FTP, Telnet, SMTP, SMB, bases de datos,
    etc.) para detectar servicios sensibles expuestos a la red.

    Returns:
        Lista de Finding con inventario, alertas de exposicion y servicios
        sensibles detectados.
    """
    if not is_linux():
        return [
            Finding(
                check_id=CHECK_ID,
                title="Verificaci\u00f3n de servicios no disponible en esta plataforma",
                severity="info",
                status="unsupported",
                category="network",
                evidence="La enumeraci\u00f3n de servicios requiere el comando ss de Linux",
                remediation="Usar herramientas nativas del SO para el inventario de servicios en esta plataforma.",
                points=0,
            )
        ]

    result = run_command(["ss", "-lntup"])
    if result.returncode != 0:
        return [
            Finding(
                check_id=CHECK_ID,
                title="No se pudieron enumerar los servicios en escucha",
                severity="low",
                status="info",
                category="network",
                evidence=result.stderr or "comando ss no disponible",
                remediation="Instalar iproute2 y volver a ejecutar la auditor\u00eda.",
                points=0,
            )
        ]

    listeners = _parse_listeners(result.stdout)
    exposed = [item for item in listeners if item["addr"] not in {"127.0.0.1", "::1", "localhost"}]

    findings: list[Finding] = [
        Finding(
            check_id=CHECK_ID,
            title="Inventario de servicios en escucha",
            severity="info",
            status="info",
            category="network",
            evidence=f"Detectados {len(listeners)} oyentes, {len(exposed)} expuestos",
            remediation="Mantener el inventario de servicios m\u00ednimo y revisado.",
            points=0,
        )
    ]

    if len(exposed) >= 5:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="M\u00faltiples servicios de red expuestos",
                severity="medium",
                status="warn",
                category="network",
                evidence=f"{len(exposed)} oyentes no loopback detectados",
                remediation="Deshabilitar servicios innecesarios y restringir el acceso entrante.",
                points=10,
            )
        )
    elif len(exposed) == 0:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Sin servicios en escucha expuestos externamente",
                severity="info",
                status="pass",
                category="network",
                evidence="Todos los oyentes est\u00e1n vinculados a loopback o no se detect\u00f3 ninguno",
                remediation="Mantener esta postura de principio de exposici\u00f3n m\u00ednima.",
                points=0,
            )
        )

    sensitive_hits = [item for item in exposed if item["port"] in SENSITIVE_PORTS]
    if sensitive_hits:
        labels = ", ".join(
            f"{entry['port']}({SENSITIVE_PORTS[entry['port']]})" for entry in sensitive_hits[:8]
        )
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Puertos de red sensibles expuestos",
                severity="high",
                status="warn",
                category="network",
                evidence=f"Puertos sensibles expuestos: {labels}",
                remediation="Vincular servicios a interfaces de confianza y aplicar ACLs de firewall estrictas.",
                points=12,
            )
        )

    return findings


def _parse_listeners(output: str) -> list[Listener]:
    """Parsea la salida de ss -lntup extrayendo direcciones y puertos de escucha.

    Similar a _parse_listeners de ports.py pero adaptado al formato con
    informacion de proceso (-p), que tiene columnas adicionales. La direccion
    local esta en la quinta columna.

    Args:
        output: Salida completa del comando ss -lntup.

    Returns:
        Lista de diccionarios Listener con addr y port.
    """
    listeners: list[Listener] = []
    for line in output.splitlines():
        if not line or line.startswith("Netid"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue

        local = parts[4]
        if ":" not in local:
            continue
        addr, port_raw = local.rsplit(":", 1)
        addr = addr.strip("[]")
        if not port_raw.isdigit():
            continue
        listeners.append({"addr": addr, "port": int(port_raw)})
    return listeners
