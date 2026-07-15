from __future__ import annotations

from pathlib import Path

from oraculum.models import Finding
from oraculum.utils import is_linux, parse_ssh_directives, run_command, safe_read_text

CHECK_ID = "ssh"


def run() -> list[Finding]:
    """Ejecuta verificaciones de configuracion del servidor SSH.

    Solo aplica en Linux. Lee /etc/ssh/sshd_config y verifica:
    - PermitRootLogin: debe ser 'no' o 'prohibit-password'.
    - PasswordAuthentication: debe ser 'no' (solo claves).
    - Estado de escucha del socket SSH en el puerto configurado.

    Returns:
        Lista de Finding con los resultados de cada verificacion SSH.
    """
    if not is_linux():
        return [
            Finding(
                check_id=CHECK_ID,
                title="Verificaci\u00f3n SSH no disponible en esta plataforma",
                severity="info",
                status="unsupported",
                category="ssh",
                evidence="La auditor\u00eda SSH es solo para Linux",
                remediation="Ejecutar ORACULUM en un host Linux para verificaciones de configuraci\u00f3n SSH.",
                points=0,
            )
        ]

    findings: list[Finding] = []
    config_path = Path("/etc/ssh/sshd_config")
    if not config_path.exists():
        return [
            Finding(
                check_id=CHECK_ID,
                title="Archivo de configuraci\u00f3n SSH no encontrado",
                severity="medium",
                status="warn",
                category="ssh",
                evidence="/etc/ssh/sshd_config no encontrado",
                remediation="Instalar y configurar el servidor OpenSSH solo si es necesario.",
                points=8,
            )
        ]

    text = safe_read_text(config_path) or ""
    directives = parse_ssh_directives(text)

    permit_root_login = directives.get("permitrootlogin", "prohibit-password").lower()
    if permit_root_login in {"yes", "without-password"}:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Inicio de sesi\u00f3n SSH como root habilitado",
                severity="high",
                status="fail",
                category="ssh",
                evidence=f"PermitRootLogin {permit_root_login}",
                remediation="Establecer `PermitRootLogin no` y recargar sshd.",
                points=20,
            )
        )
    else:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Inicio de sesi\u00f3n SSH como root deshabilitado",
                severity="info",
                status="pass",
                category="ssh",
                evidence=f"PermitRootLogin {permit_root_login}",
                remediation="Mantener el inicio de sesi\u00f3n root deshabilitado para SSH.",
                points=0,
            )
        )

    password_auth = directives.get("passwordauthentication", "yes").lower()
    if password_auth == "yes":
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Autenticaci\u00f3n por contrase\u00f1a SSH habilitada",
                severity="high",
                status="fail",
                category="ssh",
                evidence=f"PasswordAuthentication {password_auth}",
                remediation="Establecer `PasswordAuthentication no` y usar claves SSH.",
                points=15,
            )
        )
    else:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Autenticaci\u00f3n por contrase\u00f1a SSH deshabilitada",
                severity="info",
                status="pass",
                category="ssh",
                evidence=f"PasswordAuthentication {password_auth}",
                remediation="Mantener la autenticaci\u00f3n por contrase\u00f1a deshabilitada para SSH remoto.",
                points=0,
            )
        )

    socket_findings = _ssh_socket_finding(directives)
    findings.extend(socket_findings)
    return findings


def _ssh_socket_finding(directives: dict[str, str]) -> list[Finding]:
    """Verifica en que puerto esta escuchando el servidor SSH.

    Usa ss -ltn para listar puertos en escucha y compara con el puerto
    configurado en sshd_config (por defecto 22). Si el puerto configurado
    esta en escucha, emite una advertencia para restringir el acceso.

    Args:
        directives: Directivas parseadas de sshd_config.

    Returns:
        Lista con un Finding indicando si SSH esta o no en escucha.
    """
    result = run_command(["ss", "-ltn"])
    if result.returncode != 0:
        return [
            Finding(
                check_id=CHECK_ID,
                title="No se pudo determinar el estado de escucha SSH",
                severity="low",
                status="info",
                category="ssh",
                evidence=result.stderr or "comando ss no disponible",
                remediation="Instalar iproute2 o verificar manualmente la exposici\u00f3n del socket sshd.",
                points=0,
            )
        ]

    configured_port = directives.get("port", "22")
    open_ports = _extract_listen_ports(result.stdout)
    target_port = int(configured_port) if configured_port.isdigit() else 22
    is_listening = target_port in open_ports

    if is_listening:
        return [
            Finding(
                check_id=CHECK_ID,
                title="El servicio SSH est\u00e1 escuchando",
                severity="low",
                status="warn",
                category="ssh",
                evidence=f"El puerto TCP {target_port} est\u00e1 escuchando",
                remediation="Asegurar que las reglas del firewall restrinjan el acceso SSH a or\u00edgenes confiables.",
                points=2,
            )
        ]
    return [
        Finding(
            check_id=CHECK_ID,
            title="El servicio SSH no est\u00e1 escuchando",
            severity="info",
            status="pass",
            category="ssh",
            evidence=f"No hay escucha en el puerto SSH configurado {target_port}",
            remediation="No se requiere acci\u00f3n si no se necesita acceso SSH.",
            points=0,
        )
    ]


def _extract_listen_ports(output: str) -> set[int]:
    """Extrae los puertos TCP en estado LISTEN de la salida de ss -ltn.

    Args:
        output: Salida completa del comando ss -ltn.

    Returns:
        Conjunto de enteros con los puertos en escucha.
    """
    ports: set[int] = set()
    for line in output.splitlines():
        if "LISTEN" not in line:
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        local_addr = parts[3]
        if ":" not in local_addr:
            continue
        maybe_port = local_addr.rsplit(":", 1)[-1]
        if maybe_port.isdigit():
            ports.add(int(maybe_port))
    return ports
