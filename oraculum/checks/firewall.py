from __future__ import annotations

from oraculum.models import Finding
from oraculum.utils import is_linux, run_command

CHECK_ID = "firewall"


def run() -> list[Finding]:
    """Ejecuta verificacion de firewall: ufw, nftables, iptables.

    Solo aplica en Linux. Prueba los firewalls en orden de preferencia:
    ufw > nftables > iptables. Si ninguno esta activo, emite un fallo
    critico.

    Returns:
        Lista con un Finding del resultado de la verificacion.
    """
    if not is_linux():
        return [
            Finding(
                check_id=CHECK_ID,
                title="Verificaci\u00f3n de firewall no disponible en esta plataforma",
                severity="info",
                status="unsupported",
                category="firewall",
                evidence="La auditor\u00eda de firewall requiere Linux (ufw/nftables/iptables)",
                remediation="Usar el firewall nativo del SO: Windows Defender Firewall o PF de macOS.",
                points=0,
            )
        ]

    ufw = _check_ufw()
    if ufw is not None:
        return [ufw]

    nft = _check_nftables()
    if nft is not None:
        return [nft]

    iptables = _check_iptables()
    if iptables is not None:
        return [iptables]

    return [
        Finding(
            check_id=CHECK_ID,
            title="No se detect\u00f3 ning\u00fan firewall activo",
            severity="high",
            status="fail",
            category="firewall",
            evidence="ufw/nftables/iptables no activos o no disponibles",
            remediation="Habilitar un firewall de host (ufw, nftables o pol\u00edtica de iptables).",
            points=20,
        )
    ]


def _check_ufw() -> Finding | None:
    """Verifica si UFW esta activo.

    Ejecuta 'ufw status'. Si el comando no existe (returncode 127) devuelve
    None indicando que se debe probar el siguiente firewall.

    Returns:
        Finding si UFW esta presente (activo o inactivo), None si no existe.
    """
    result = run_command(["ufw", "status"])
    if result.returncode == 127:
        return None
    if "Status: active" in result.stdout:
        return Finding(
            check_id=CHECK_ID,
            title="El firewall UFW est\u00e1 activo",
            severity="info",
            status="pass",
            category="firewall",
            evidence="ufw status informa activo",
            remediation="Mantener reglas de entrada con privilegios m\u00ednimos.",
            points=0,
        )
    return Finding(
        check_id=CHECK_ID,
        title="UFW instalado pero inactivo",
        severity="high",
        status="fail",
        category="firewall",
        evidence=result.stdout or result.stderr or "ufw inactivo",
        remediation="Habilitar UFW con una pol\u00edtica de entrada de denegaci\u00f3n por defecto.",
        points=20,
    )


def _check_nftables() -> Finding | None:
    """Verifica si nftables tiene un ruleset activo.

    Ejecuta 'nft list ruleset'. Si el comando no existe devuelve None.
    Un ruleset vacio se considera fallo (firewall presente pero sin reglas).

    Returns:
        Finding si nftables esta presente, None si no existe.
    """
    result = run_command(["nft", "list", "ruleset"])
    if result.returncode == 127:
        return None
    if result.returncode == 0 and result.stdout.strip() and "table" in result.stdout:
        return Finding(
            check_id=CHECK_ID,
            title="Conjunto de reglas nftables presente",
            severity="info",
            status="pass",
            category="firewall",
            evidence="nft list ruleset devolvi\u00f3 al menos una tabla",
            remediation="Revisar la pol\u00edtica de nftables regularmente.",
            points=0,
        )
    return Finding(
        check_id=CHECK_ID,
        title="nftables disponible pero sin conjunto de reglas activo",
        severity="high",
        status="fail",
        category="firewall",
        evidence=result.stderr or "Conjunto de reglas nftables vac\u00edo o inaccesible",
        remediation="Definir y cargar reglas nftables antes de exponer servicios.",
        points=20,
    )


def _check_iptables() -> Finding | None:
    """Verifica si iptables tiene reglas definidas.

    Ejecuta 'iptables -L'. Si el comando no existe o falla, devuelve un
    Finding de advertencia.

    Returns:
        Finding del estado de iptables, o None solo si el binario no existe.
    """
    result = run_command(["iptables", "-L"])
    if result.returncode == 127:
        return None
    if result.returncode == 0 and "Chain" in result.stdout:
        return Finding(
            check_id=CHECK_ID,
            title="Reglas iptables detectadas",
            severity="info",
            status="pass",
            category="firewall",
            evidence="iptables -L devolvi\u00f3 definiciones de cadena",
            remediation="Asegurar que las reglas est\u00e9n persistidas y con privilegios m\u00ednimos.",
            points=0,
        )
    return Finding(
        check_id=CHECK_ID,
        title="iptables no disponible o inaccesible",
        severity="medium",
        status="warn",
        category="firewall",
        evidence=result.stderr or "el comando iptables fall\u00f3",
        remediation="Validar el backend del firewall y los permisos.",
        points=10,
    )
