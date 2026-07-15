from __future__ import annotations

from oraculum.models import Finding
from oraculum.utils import is_linux, run_command, safe_read_text

CHECK_ID = "auth"


def run() -> list[Finding]:
    """Ejecuta verificaciones de autenticacion: fail2ban y PAM.

    Solo aplica en Linux. Verifica que fail2ban este presente para mitigar
    fuerza bruta, y que las politicas PAM de bloqueo (faillock) y calidad
    de contrasenas (pwquality) esten configuradas.

    Returns:
        Lista de Finding con los resultados de las verificaciones.
    """
    if not is_linux():
        return [
            Finding(
                check_id=CHECK_ID,
                title="Verificaci\u00f3n de autenticaci\u00f3n no disponible en esta plataforma",
                severity="info",
                status="unsupported",
                category="authentication",
                evidence="Las verificaciones de PAM y fail2ban son solo para Linux",
                remediation="Usar los controles de autenticaci\u00f3n nativos del SO en esta plataforma.",
                points=0,
            )
        ]

    findings: list[Finding] = []

    fail2ban_result = _check_fail2ban()
    findings.append(fail2ban_result)

    findings.extend(_check_pam_basics())
    return findings


def _check_fail2ban() -> Finding:
    """Verifica si fail2ban esta presente y habilitado en el sistema.

    Comprueba primero via systemctl is-enabled y luego via fail2ban-client
    status. Si ninguno funciona, emite una advertencia de que fail2ban
    no esta instalado.

    Returns:
        Finding con el resultado de la verificacion de fail2ban.
    """
    systemctl = run_command(["systemctl", "is-enabled", "fail2ban"])
    if systemctl.returncode == 0 and "enabled" in systemctl.stdout:
        return Finding(
            check_id=CHECK_ID,
            title="fail2ban est\u00e1 habilitado",
            severity="info",
            status="pass",
            category="authentication",
            evidence="systemctl informa que fail2ban est\u00e1 habilitado",
            remediation="Mantener las pol\u00edticas de jail de fail2ban revisadas.",
            points=0,
        )

    client = run_command(["fail2ban-client", "status"])
    if client.returncode == 0:
        return Finding(
            check_id=CHECK_ID,
            title="fail2ban presente",
            severity="info",
            status="pass",
            category="authentication",
            evidence="fail2ban-client status tuvo \u00e9xito",
            remediation="Asegurar que el servicio est\u00e9 habilitado al arranque.",
            points=0,
        )

    return Finding(
        check_id=CHECK_ID,
        title="fail2ban no detectado",
        severity="low",
        status="warn",
        category="authentication",
        evidence=systemctl.stderr or client.stderr or "No se encontr\u00f3 se\u00f1al de fail2ban",
        remediation="Instalar y configurar fail2ban para mitigaci\u00f3n de fuerza bruta.",
        points=5,
    )


def _check_pam_basics() -> list[Finding]:
    """Verifica politicas PAM basicas: faillock y pwquality.

    Lee /etc/pam.d/common-auth y /etc/pam.d/common-password (estilo Debian)
    buscando los modulos pam_faillock.so y pam_pwquality.so. Si los archivos
    no existen, devuelve unsupported.

    Returns:
        Lista de Finding con resultados de faillock y pwquality.
    """
    findings: list[Finding] = []

    common_auth = safe_read_text("/etc/pam.d/common-auth")
    common_password = safe_read_text("/etc/pam.d/common-password")
    if common_auth is None and common_password is None:
        return [
            Finding(
                check_id=CHECK_ID,
                title="Verificaciones b\u00e1sicas de PAM no soportadas",
                severity="info",
                status="unsupported",
                category="authentication",
                evidence="Archivos PAM tipo Debian no presentes",
                remediation="Validar pol\u00edticas PAM equivalentes para su distribuci\u00f3n.",
                points=0,
            )
        ]

    auth_text = common_auth or ""
    pass_text = common_password or ""

    has_faillock = "pam_faillock.so" in auth_text
    has_pwquality = "pam_pwquality.so" in pass_text

    if has_faillock:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Pol\u00edtica PAM faillock presente",
                severity="info",
                status="pass",
                category="authentication",
                evidence="pam_faillock.so encontrado en /etc/pam.d/common-auth",
                remediation="Mantener los umbrales de bloqueo ajustados a su modelo de riesgo.",
                points=0,
            )
        )
    else:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Pol\u00edtica PAM faillock no detectada",
                severity="medium",
                status="warn",
                category="authentication",
                evidence="pam_faillock.so no encontrado en /etc/pam.d/common-auth",
                remediation="Habilitar controles de bloqueo de cuenta PAM con pam_faillock.",
                points=8,
            )
        )

    if has_pwquality:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Pol\u00edtica de calidad de contrase\u00f1as PAM presente",
                severity="info",
                status="pass",
                category="authentication",
                evidence="pam_pwquality.so encontrado en /etc/pam.d/common-password",
                remediation="Mantener la complejidad de contrase\u00f1as y la revisi\u00f3n de pol\u00edticas.",
                points=0,
            )
        )
    else:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Pol\u00edtica de calidad de contrase\u00f1as PAM no detectada",
                severity="medium",
                status="warn",
                category="authentication",
                evidence="pam_pwquality.so no encontrado en /etc/pam.d/common-password",
                remediation="A\u00f1adir pol\u00edtica pam_pwquality para reforzar los controles de contrase\u00f1as.",
                points=8,
            )
        )

    return findings
