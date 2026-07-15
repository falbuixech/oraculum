from __future__ import annotations

from typing import TypedDict

from oraculum.models import Finding
from oraculum.utils import is_linux, run_command

CHECK_ID = "ports"


class Listener(TypedDict):
    addr: str
    port: int


def run() -> list[Finding]:
    """Verifica los puertos TCP en escucha usando ss -lnt.

    Solo aplica en Linux. Clasifica los oyentes como locales (loopback)
    o expuestos externamente. Alerta si hay mas de 10 oyentes expuestos
    (high) o entre 5 y 9 (medium).

    Returns:
        Lista de Finding con inventario y alertas de puertos expuestos.
    """
    if not is_linux():
        return [
            Finding(
                check_id=CHECK_ID,
                title="Verificaci\u00f3n de puertos no disponible en esta plataforma",
                severity="info",
                status="unsupported",
                category="network",
                evidence="La enumeraci\u00f3n de puertos TCP requiere el comando ss de Linux",
                remediation="Usar netstat -an en Windows o lsof en macOS para auditar puertos en escucha.",
                points=0,
            )
        ]

    result = run_command(["ss", "-lnt"])
    if result.returncode != 0:
        return [
            Finding(
                check_id=CHECK_ID,
                title="No se pudieron enumerar los puertos TCP en escucha",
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

    findings = [
        Finding(
            check_id=CHECK_ID,
            title="Inventario de puertos TCP abiertos en escucha",
            severity="info",
            status="info",
            category="network",
            evidence=f"Detectados {len(listeners)} oyentes, {len(exposed)} accesibles externamente",
            remediation="Mantener los puertos accesibles externamente al m\u00ednimo estricto.",
            points=0,
        )
    ]

    if len(exposed) >= 10:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="N\u00famero elevado de oyentes TCP accesibles externamente",
                severity="high",
                status="warn",
                category="network",
                evidence=f"{len(exposed)} oyentes externos detectados",
                remediation="Reducir la superficie de ataque y bloquear puertos innecesarios usando la pol\u00edtica de firewall del host.",
                points=15,
            )
        )
    elif len(exposed) >= 5:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="M\u00faltiples oyentes TCP accesibles externamente",
                severity="medium",
                status="warn",
                category="network",
                evidence=f"{len(exposed)} oyentes externos detectados",
                remediation="Revisar cada servicio abierto por necesidad de negocio y restricci\u00f3n de red.",
                points=8,
            )
        )
    else:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Oyentes TCP accesibles externamente limitados",
                severity="info",
                status="pass",
                category="network",
                evidence=f"{len(exposed)} oyentes externos detectados",
                remediation="Mantener una postura de exposici\u00f3n m\u00ednima para los servicios de red.",
                points=0,
            )
        )

    return findings


def _parse_listeners(output: str) -> list[Listener]:
    """Parsea la salida de ss -lnt extrayendo direcciones y puertos de escucha.

    Procesa lineas con formato 'LISTEN addr:port', extrayendo la parte local
    (cuarto campo). Soporta direcciones IPv6 entre corchetes.

    Args:
        output: Salida completa del comando ss -lnt.

    Returns:
        Lista de diccionarios Listener con addr y port.
    """
    listeners: list[Listener] = []
    for line in output.splitlines():
        if not line or line.startswith("State") or line.startswith("Recv-Q"):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue

        local = parts[3]
        if ":" not in local:
            continue
        addr, port_raw = local.rsplit(":", 1)
        addr = addr.strip("[]")
        if not port_raw.isdigit():
            continue
        listeners.append({"addr": addr, "port": int(port_raw)})
    return listeners
