from __future__ import annotations

from pathlib import Path
from typing import TypedDict

from oraculum.models import Finding
from oraculum.utils import is_linux, safe_read_text

CHECK_ID = "users"


NON_INTERACTIVE_SHELL_HINTS = {"nologin", "false", "sync", "halt", "shutdown"}


class PasswdRecord(TypedDict):
    user: str
    uid: int
    gid: int
    gecos: str
    home: str
    shell: str


def run() -> list[Finding]:
    """Ejecuta verificaciones de cuentas de usuario en el sistema.

    Solo aplica en Linux. Lee /etc/passwd para inventariar usuarios
    interactivos, detectar cuentas con UID 0 inesperadas (critico) y
    listar miembros de grupos sudo/wheel desde /etc/group.

    Returns:
        Lista de Finding con inventario de usuarios y alertas de privilegios.
    """
    if not is_linux():
        return [
            Finding(
                check_id=CHECK_ID,
                title="Verificaci\u00f3n de cuentas de usuario no disponible en esta plataforma",
                severity="info",
                status="unsupported",
                category="identity",
                evidence="La enumeraci\u00f3n de usuarios desde /etc/passwd es solo para Linux",
                remediation="Usar net user en Windows o dscl en macOS para el inventario de usuarios.",
                points=0,
            )
        ]

    passwd_text = safe_read_text("/etc/passwd")
    if passwd_text is None:
        return [
            Finding(
                check_id=CHECK_ID,
                title="No se pudo leer /etc/passwd",
                severity="medium",
                status="unsupported",
                category="identity",
                evidence="/etc/passwd no disponible",
                remediation="Verificar los permisos del sistema de archivos local y el entorno Linux.",
                points=0,
            )
        ]

    records = _parse_passwd(passwd_text)
    interactive = [r["user"] for r in records if _is_interactive(r["shell"])]
    uid0_accounts = [r["user"] for r in records if int(r["uid"]) == 0]
    unexpected_uid0 = [u for u in uid0_accounts if u != "root"]

    findings: list[Finding] = [
        Finding(
            check_id=CHECK_ID,
            title="Inventario de cuentas interactivas",
            severity="info",
            status="info",
            category="identity",
            evidence=f"Usuarios interactivos: {', '.join(interactive) if interactive else 'ninguno'}",
            remediation="Revisar las cuentas interactivas y deshabilitar identidades obsoletas.",
            points=0,
        )
    ]

    if unexpected_uid0:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Cuenta con UID 0 inesperada detectada",
                severity="critical",
                status="fail",
                category="identity",
                evidence=f"Cuentas con UID 0: {', '.join(unexpected_uid0)}",
                remediation="Eliminar UID 0 de cuentas no root y revisar las rutas de escalado.",
                points=25,
            )
        )
    else:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Sin cuentas UID 0 inesperadas",
                severity="info",
                status="pass",
                category="identity",
                evidence="Solo root tiene UID 0",
                remediation="Mantener UID 0 restringido a root.",
                points=0,
            )
        )

    sudo_members = _sudo_or_wheel_members()
    findings.append(
        Finding(
            check_id=CHECK_ID,
            title="Pertenencia a grupos privilegiados",
            severity="info",
            status="info",
            category="identity",
            evidence=(
                f"Miembros de sudo/wheel: {', '.join(sudo_members)}"
                if sudo_members
                else "No se encontraron miembros directos de sudo/wheel en /etc/group"
            ),
            remediation="Limitar los grupos privilegiados a los administradores necesarios.",
            points=0,
        )
    )

    return findings


def _parse_passwd(text: str) -> list[PasswdRecord]:
    """Parsea el contenido de /etc/passwd en registros estructurados.

    Cada linea valida debe tener al menos 7 campos separados por ':'.
    Descarta lineas con UID o GID no numericos.

    Args:
        text: Contenido completo de /etc/passwd.

    Returns:
        Lista de PasswdRecord con usuario, uid, gid, gecos, home y shell.
    """
    records: list[PasswdRecord] = []
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            continue
        user, _, uid, gid, gecos, home, shell = parts[:7]
        if not uid.isdigit() or not gid.isdigit():
            continue
        records.append(
            {
                "user": user,
                "uid": int(uid),
                "gid": int(gid),
                "gecos": gecos,
                "home": home,
                "shell": shell,
            }
        )
    return records


def _is_interactive(shell: str) -> bool:
    """Determina si un shell es interactivo basado en su nombre base.

    Considera no-interactivos los shells cuyo nombre base esta en
    NON_INTERACTIVE_SHELL_HINTS: nologin, false, sync, halt, shutdown.

    Args:
        shell: Ruta completa del shell (ej. '/usr/sbin/nologin').

    Returns:
        True si el shell es potencialmente interactivo, False en caso contrario.
    """
    shell_name = Path(shell).name.lower()
    return shell_name not in NON_INTERACTIVE_SHELL_HINTS


def _sudo_or_wheel_members() -> list[str]:
    """Obtiene los miembros de los grupos sudo y wheel desde /etc/group.

    Lee /etc/group y extrae los usuarios listados en los grupos 'sudo'
    y 'wheel', que son los grupos de administradores tipicos en Linux.

    Returns:
        Lista ordenada de nombres de usuario con privilegios sudo/wheel.
    """
    group_text = safe_read_text("/etc/group")
    if not group_text:
        return []

    members: set[str] = set()
    for line in group_text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 4:
            continue
        group_name = parts[0]
        if group_name not in {"sudo", "wheel"}:
            continue
        listed = [item.strip() for item in parts[3].split(",") if item.strip()]
        members.update(listed)
    return sorted(members)
