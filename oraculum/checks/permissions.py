from __future__ import annotations

import os
from pathlib import Path

from oraculum.models import Finding
from oraculum.utils import is_linux

CHECK_ID = "permissions"
WORLD_WRITABLE_PATHS = ["/etc", "/usr/local/bin", "/opt", "/var/www"]
SUID_SCAN_PATHS = ["/usr/bin", "/usr/local/bin", "/bin", "/sbin", "/opt", "/tmp", "/var/tmp"]
MAX_WORLD_WRITABLE_HITS = 40
MAX_SUID_HITS = 60


def run() -> list[Finding]:
    """Ejecuta verificaciones de permisos de archivos en rutas sensibles.

    Solo aplica en Linux. Busca archivos con permisos de escritura para todos
    (world-writable) en /etc, /usr/local/bin, /opt, /var/www. Busca binarios
    SUID/SGID en /usr/bin, /usr/local/bin, /bin, /sbin, /opt, /tmp, /var/tmp.
    Alerta especialmente sobre SUID/SGID en rutas inusuales como /tmp o /opt.

    Returns:
        Lista de Finding con resultados de world-writable y SUID/SGID.
    """
    if not is_linux():
        return [
            Finding(
                check_id=CHECK_ID,
                title="Verificaci\u00f3n de permisos no disponible en esta plataforma",
                severity="info",
                status="unsupported",
                category="filesystem",
                evidence="Las verificaciones de permisos de archivos son espec\u00edficas de Linux",
                remediation="Usar icacls en Windows o ls -la en macOS para auditor\u00edas de permisos.",
                points=0,
            )
        ]

    world_writable = _find_world_writable()
    suid_sgid = _find_suid_sgid()

    findings: list[Finding] = []

    if world_writable:
        sample = ", ".join(world_writable[:5])
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Rutas sensibles con permisos de escritura para todos encontradas",
                severity="high",
                status="fail",
                category="filesystem",
                evidence=f"Encontradas {len(world_writable)} entradas con escritura para todos. Muestra: {sample}",
                remediation="Eliminar los bits de escritura para todos de las rutas sensibles (chmod o-w).",
                points=15,
            )
        )
    else:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Sin entradas con escritura para todos en rutas sensibles",
                severity="info",
                status="pass",
                category="filesystem",
                evidence=f"Escaneado: {', '.join(WORLD_WRITABLE_PATHS)}",
                remediation="Continuar monitorizando los permisos de escritura en rutas cr\u00edticas.",
                points=0,
            )
        )

    if suid_sgid:
        suspicious = [p for p in suid_sgid if p.startswith("/tmp") or p.startswith("/var/tmp") or p.startswith("/opt")]
        if suspicious:
            findings.append(
                Finding(
                    check_id=CHECK_ID,
                    title="Binarios SUID/SGID potencialmente riesgosos en rutas inusuales",
                    severity="high",
                    status="warn",
                    category="filesystem",
                    evidence=f"Entradas SUID/SGID sospechosas: {', '.join(suspicious[:8])}",
                    remediation="Revisar la propiedad y necesidad de los binarios SUID/SGID en rutas personalizadas.",
                    points=12,
                )
            )

        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Inventario SUID/SGID",
                severity="info",
                status="info",
                category="filesystem",
                evidence=f"Detectadas {len(suid_sgid)} entradas SUID/SGID. Muestra: {', '.join(suid_sgid[:6])}",
                remediation="Auditar los binarios SUID/SGID peri\u00f3dicamente y eliminar los bits innecesarios.",
                points=0,
            )
        )
    else:
        findings.append(
            Finding(
                check_id=CHECK_ID,
                title="Sin entradas SUID/SGID descubiertas en las rutas escaneadas",
                severity="info",
                status="info",
                category="filesystem",
                evidence=f"Escaneado: {', '.join(SUID_SCAN_PATHS)}",
                remediation="Si esto es inesperado, ejecutar un inventario completo privilegiado del sistema de archivos.",
                points=0,
            )
        )

    return findings


def _find_world_writable() -> list[str]:
    """Encuentra archivos/directorios con permiso de escritura para otros.

    Recorre WORLD_WRITABLE_PATHS con os.walk y verifica el bit 0o002
    (write for other) de cada entrada, ignorando enlaces simbolicos.
    Se detiene al alcanzar MAX_WORLD_WRITABLE_HITS para evitar escaneos
    excesivamente largos.

    Returns:
        Lista de rutas absolutas con permiso world-writable.
    """
    hits: list[str] = []
    for base in WORLD_WRITABLE_PATHS:
        base_path = Path(base)
        if not base_path.exists():
            continue
        for root, dirs, files in os.walk(base, topdown=True):
            entries = dirs + files
            for name in entries:
                full_path = Path(root) / name
                try:
                    mode = full_path.stat(follow_symlinks=False).st_mode
                except (PermissionError, FileNotFoundError, OSError):
                    continue
                if mode & 0o002:
                    hits.append(str(full_path))
                    if len(hits) >= MAX_WORLD_WRITABLE_HITS:
                        return hits
    return hits


def _find_suid_sgid() -> list[str]:
    """Encuentra archivos con bits SUID (0o4000) o SGID (0o2000) activos.

    Recorre SUID_SCAN_PATHS buscando archivos regulares con estos bits.
    Se detiene al alcanzar MAX_SUID_HITS para limitar el tiempo de escaneo.

    Returns:
        Lista de rutas absolutas de archivos SUID/SGID encontrados.
    """
    hits: list[str] = []
    for base in SUID_SCAN_PATHS:
        base_path = Path(base)
        if not base_path.exists():
            continue
        for root, _, files in os.walk(base, topdown=True):
            for name in files:
                full_path = Path(root) / name
                try:
                    mode = full_path.stat(follow_symlinks=False).st_mode
                except (PermissionError, FileNotFoundError, OSError):
                    continue
                if mode & 0o6000:
                    hits.append(str(full_path))
                    if len(hits) >= MAX_SUID_HITS:
                        return hits
    return hits
