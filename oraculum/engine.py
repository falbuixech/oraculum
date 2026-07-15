from __future__ import annotations

from collections.abc import Callable
from time import perf_counter
from typing import Any

from oraculum.checks import (
    auth,
    enabled_services,
    firewall,
    permissions,
    ports,
    services,
    ssh,
    system,
    updates,
    users,
)
from oraculum.models import Finding, ScanMetadata, ScanReport
from oraculum.profiles import apply_profile, get_profile
from oraculum.scoring import compute_score_breakdown
from oraculum.utils import CommandResult, detect_platform, hostname

CheckFn = Callable[[], list[Finding]]
# Firma de los checks remotos: reciben un executor y la plataforma, devuelven hallazgos
RemoteCheckFn = Callable[[Any, str], list[Finding]]

CHECK_REGISTRY: dict[str, CheckFn] = {
    "system": system.run,
    "ssh": ssh.run,
    "firewall": firewall.run,
    "ports": ports.run,
    "enabled_services": enabled_services.run,
    "services": services.run,
    "users": users.run,
    "permissions": permissions.run,
    "updates": updates.run,
    "auth": auth.run,
}


def available_checks() -> list[str]:
    return sorted(CHECK_REGISTRY.keys())


def resolve_checks(
    include: list[str] | None = None,
    exclude: list[str] | None = None,
    profile: str | None = None,
) -> list[str]:
    selected = available_checks()
    spec = get_profile(profile)

    if spec.include_checks:
        profile_include = set(spec.include_checks)
        selected = [name for name in selected if name in profile_include]

    if spec.exclude_checks:
        profile_exclude = set(spec.exclude_checks)
        selected = [name for name in selected if name not in profile_exclude]

    if include:
        include_set = {item.strip() for item in include if item.strip()}
        selected = [name for name in selected if name in include_set]

    if exclude:
        exclude_set = {item.strip() for item in exclude if item.strip()}
        selected = [name for name in selected if name not in exclude_set]

    return selected


def run_scan(
    include: list[str] | None = None,
    exclude: list[str] | None = None,
    profile: str | None = "workstation",
) -> ScanReport:
    started = perf_counter()
    selected = resolve_checks(include=include, exclude=exclude, profile=profile)
    findings: list[Finding] = []

    for check_name in selected:
        check = CHECK_REGISTRY.get(check_name)
        if check is None:
            continue
        try:
            findings.extend(check())
        except Exception as exc:
            findings.append(
                Finding(
                    check_id=check_name,
                    title=f"Check crashed: {check_name}",
                    severity="medium",
                    status="unsupported",
                    category="runtime",
                    evidence=str(exc),
                    remediation="Revisar la implementacion del check y los requisitos de ejecucion.",
                    points=0,
                )
            )

    apply_profile(findings, profile)
    scoring = compute_score_breakdown(findings)
    score = scoring.final_score
    rating = scoring.rating_label
    rating_slug = scoring.rating_slug

    duration = round(perf_counter() - started, 3)
    metadata = ScanMetadata(
        hostname=hostname(),
        platform_info=detect_platform(),
        duration_seconds=duration,
        scan_profile=profile or "workstation",
    )
    return ScanReport(
        metadata=metadata,
        selected_checks=selected,
        findings=findings,
        score=score,
        rating=rating,
        rating_slug=rating_slug,
        scoring=scoring,
    )


def run_remote_scan(
    host: str,
    executor: Any,
    platform: str,
    profile: str | None = "workstation",
) -> ScanReport:
    """Ejecuta un escaneo remoto sobre un host usando el executor proporcionado.

    Utiliza REMOTE_CHECK_REGISTRY para resolver dinamicamente que funcion
    de check remoto ejecutar. Los checks sin implementacion remota reciben
    un Finding 'unsupported' generico.
    """
    started = perf_counter()
    selected = resolve_checks(profile=profile)
    findings: list[Finding] = []

    if not selected:
        selected = ["system"]

    for check_name in selected:
        try:
            # Buscamos el check en el registro de implementaciones remotas
            check_fn = REMOTE_CHECK_REGISTRY.get(check_name)
            if check_fn is not None:
                findings.extend(check_fn(executor, platform))
            else:
                # Check sin implementacion remota: hallazgo generico
                findings.append(
                    Finding(
                        check_id=check_name,
                        title=f"{check_name}: no disponible en escaneo remoto",
                        severity="info",
                        status="unsupported",
                        category="runtime",
                        evidence="Este check no tiene implementacion remota todavia.",
                        remediation="Ejecutar un escaneo local en la maquina remota.",
                        points=0,
                    )
                )
        except Exception as exc:
            findings.append(
                Finding(
                    check_id=check_name,
                    title=f"Check remoto fallido: {check_name}",
                    severity="medium",
                    status="unsupported",
                    category="runtime",
                    evidence=str(exc),
                    remediation="Verificar conectividad y credenciales.",
                    points=0,
                )
            )

    apply_profile(findings, profile)
    scoring = compute_score_breakdown(findings)
    score = scoring.final_score
    rating = scoring.rating_label
    rating_slug = scoring.rating_slug

    duration = round(perf_counter() - started, 3)
    metadata = ScanMetadata(
        hostname=host,
        platform_info=platform,
        duration_seconds=duration,
        scan_profile=profile or "workstation",
    )
    return ScanReport(
        metadata=metadata,
        selected_checks=selected,
        findings=findings,
        score=score,
        rating=rating,
        rating_slug=rating_slug,
        scoring=scoring,
    )


def _exec_wrap(executor: Any, command: str) -> CommandResult:
    try:
        return executor.execute(command)
    except Exception as exc:
        return CommandResult(returncode=1, stdout="", stderr=str(exc))


def _remote_system_check(executor: Any, platform: str) -> list[Finding]:
    findings: list[Finding] = []

    if "win" in platform.lower():
        r = _exec_wrap(executor, "systeminfo")
        stdout = r.stdout
        host_line = ""
        os_line = ""
        for line in stdout.splitlines():
            low = line.lower()
            if "nombre de host" in low or "host name" in low:
                host_line = line.strip()
            if "nombre del sistema operativo" in low or "os name" in low:
                os_line = line.strip()

        findings.append(
            Finding(
                check_id="system",
                title="Informacion del sistema remoto (Windows)",
                severity="info",
                status="info",
                category="system",
                evidence=f"host={host_line}, os={os_line}, platform={platform}",
                remediation="Referencia de inventario.",
                points=0,
            )
        )
    else:
        r = _exec_wrap(executor, "uname -a && cat /etc/os-release 2>/dev/null || true")
        host_line = r.stdout.splitlines()[0] if r.stdout else ""
        findings.append(
            Finding(
                check_id="system",
                title="Informacion del sistema remoto (Linux)",
                severity="info",
                status="info",
                category="system",
                evidence=f"uname={host_line}, platform={platform}",
                remediation="Referencia de inventario.",
                points=0,
            )
        )

    return findings


def _remote_users_check(executor: Any, platform: str) -> list[Finding]:
    findings: list[Finding] = []

    if "win" in platform.lower():
        r = _exec_wrap(executor, "net user")
        findings.append(
            Finding(
                check_id="users",
                title="Usuarios locales (Windows)",
                severity="info",
                status="info",
                category="users",
                evidence=r.stdout[:500] if r.stdout else r.stderr,
                remediation="Revisar cuentas locales innecesarias.",
                points=0,
            )
        )
        r_adm = _exec_wrap(executor, "net localgroup Administradores")
        if r_adm.returncode == 0 and r_adm.stdout:
            findings.append(
                Finding(
                    check_id="users",
                    title="Miembros del grupo Administradores",
                    severity="high",
                    status="warn",
                    category="users",
                    evidence=r_adm.stdout[:500],
                    remediation="Auditar miembros del grupo de administradores.",
                    points=10,
                )
            )
    else:
        r = _exec_wrap(executor, "cat /etc/passwd 2>/dev/null | head -40")
        findings.append(
            Finding(
                check_id="users",
                title="Usuarios del sistema (Linux)",
                severity="info",
                status="info",
                category="users",
                evidence=r.stdout[:500] if r.stdout else r.stderr,
                remediation="Revisar cuentas con UID 0 o sudo.",
                points=0,
            )
        )
        r_root = _exec_wrap(executor, "awk -F: '($3==0){print $1}' /etc/passwd 2>/dev/null")
        if r_root.stdout:
            root_users = r_root.stdout.strip().replace("\n", ", ")
            findings.append(
                Finding(
                    check_id="users",
                    title="Cuentas con UID 0",
                    severity="high",
                    status="warn",
                    category="users",
                    evidence=root_users,
                    remediation="Solo root debe tener UID 0.",
                    points=15,
                )
            )

    return findings


def _remote_ports_check(executor: Any, platform: str) -> list[Finding]:
    findings: list[Finding] = []

    if "win" in platform.lower():
        r = _exec_wrap(executor, "netstat -an | findstr LISTENING")
    else:
        r = _exec_wrap(executor, "ss -lnt 2>/dev/null || netstat -lnt 2>/dev/null")

    all_lines = [line for line in r.stdout.splitlines() if line.strip()]
    exposed_count = sum(1 for line in all_lines if "127.0.0.1" not in line and "::1" not in line)

    findings.append(
        Finding(
            check_id="ports",
            title="Puertos en escucha (remoto)",
            severity="info",
            status="info",
            category="network",
            evidence=f"Puertos totales en escucha: {len(all_lines)}, expuestos: {exposed_count}",
            remediation="Minimizar puertos expuestos.",
            points=0,
        )
    )

    if exposed_count >= 10:
        findings.append(
            Finding(
                check_id="ports",
                title="Numero elevado de puertos expuestos",
                severity="high",
                status="warn",
                category="network",
                evidence=f"{exposed_count} puertos externamente accesibles",
                remediation="Reducir superficie de ataque.",
                points=15,
            )
        )

    return findings


def _remote_services_check(executor: Any, platform: str) -> list[Finding]:
    if "win" in platform.lower():
        r = _exec_wrap(executor, 'sc query state= all | findstr /C:"SERVICE_NAME" /C:"STATE"')
    else:
        r = _exec_wrap(executor, "systemctl list-units --type=service --no-pager 2>/dev/null | head -30 || service --status-all 2>/dev/null | head -30")

    return [
        Finding(
            check_id="services",
            title="Servicios en ejecucion (remoto)",
            severity="info",
            status="info",
            category="services",
            evidence=r.stdout[:800] if r.stdout else r.stderr,
            remediation="Deshabilitar servicios innecesarios.",
            points=0,
        )
    ]


def _remote_firewall_check(executor: Any, platform: str) -> list[Finding]:
    findings: list[Finding] = []

    if "win" in platform.lower():
        r = _exec_wrap(executor, 'netsh advfirewall show allprofiles state')
        stdout = r.stdout.lower() if r.stdout else ""
        fw_on = "activado" in stdout or "on" in stdout

        findings.append(
            Finding(
                check_id="firewall",
                title="Estado del firewall (Windows)",
                severity="high" if not fw_on else "info",
                status="pass" if fw_on else "fail",
                category="firewall",
                evidence=r.stdout[:500] if r.stdout else r.stderr,
                remediation="Activar el firewall de Windows si esta desactivado.",
                points=0 if fw_on else 20,
            )
        )
    else:
        r = _exec_wrap(executor, "ufw status 2>/dev/null || iptables -L -n 2>/dev/null | head -20")
        findings.append(
            Finding(
                check_id="firewall",
                title="Estado del firewall (Linux)",
                severity="info",
                status="info",
                category="firewall",
                evidence=r.stdout[:500] if r.stdout else r.stderr,
                remediation="Verificar reglas de firewall.",
                points=0,
            )
        )

    return findings


def _remote_updates_check(executor: Any, platform: str) -> list[Finding]:
    if "win" in platform.lower():
        r = _exec_wrap(executor, 'wmic qfe list brief 2>nul || dism /online /get-packages 2>nul')
    else:
        r = _exec_wrap(executor, "apt list --upgradable 2>/dev/null | head -20 || yum check-update 2>/dev/null | head -20 || true")

    return [
        Finding(
            check_id="updates",
            title="Estado de actualizaciones (remoto)",
            severity="info",
            status="info",
            category="updates",
            evidence=r.stdout[:600] if r.stdout else r.stderr,
            remediation="Mantener el sistema actualizado.",
            points=0,
        )
    ]


# Registro de checks con implementacion remota.
# Definido al final del modulo porque referencia las funciones _remote_* definidas arriba.
# Cada entrada mapea nombre de check -> funcion remota.
# Los checks no listados aqui reciben un Finding 'unsupported' generico en run_remote_scan.
REMOTE_CHECK_REGISTRY: dict[str, RemoteCheckFn] = {
    "system": _remote_system_check,
    "users": _remote_users_check,
    "ports": _remote_ports_check,
    "services": _remote_services_check,
    "firewall": _remote_firewall_check,
    "updates": _remote_updates_check,
}
