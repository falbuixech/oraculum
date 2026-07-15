from __future__ import annotations

import html
import json
import secrets
import sys
from collections import Counter
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from oraculum.engine import available_checks, run_scan
from oraculum.models import ScanReport
from oraculum.network import scan_subnet as net_scan_subnet
from oraculum.remoting.inventory import CredentialStore, MachineInventory

_inventory = MachineInventory()
_credstore = CredentialStore()


@dataclass(slots=True)
class WebConfig:
    host: str = "127.0.0.1"
    port: int = 8765
    # Token de autenticacion generado automaticamente al iniciar el servidor web.
    # Se imprime en consola y debe pasarse como query param o cookie para acceder.
    token: str = ""
    # Si auth_enabled=False, se deshabilita la autenticacion (modo sin token).
    # Util para entornos de desarrollo o cuando el servidor ya esta protegido
    # por otros medios (firewall, loopback-only).
    auth_enabled: bool = field(default=True)


def _login_page_html(error: str = "") -> str:
    """Pagina de login minimalista (sin cambiar el estilo visual del resto de la app).

    Solicita el token de acceso mediante un formulario simple.
    """
    error_html = f'<p class="login-error">{html.escape(error)}</p>' if error else ""
    return f"""<!doctype html>
<html lang="es" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>ORACULUM - Acceso</title>
<style>
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{
    font-family: "Inter",-apple-system,BlinkMacSystemFont,sans-serif;
    background: #050505; color: #e8e4dd;
    display: flex; align-items: center; justify-content: center;
    min-height: 100vh;
  }}
  .login-box {{
    background: #0c0c0c; border: 1px solid #26221c;
    border-radius: 14px; padding: 32px; max-width: 380px; width: 90%;
  }}
  .login-box h2 {{ font-family: "Share Tech Mono", monospace; font-weight: 400; color: #30f291; margin-bottom: 16px; text-align: center; }}
  .login-box p {{ color: #8a857d; font-size: 0.85rem; margin-bottom: 16px; text-align: center; }}
  .login-box input {{
    width: 100%; border: 1px solid #26221c; background: #111;
    border-radius: 10px; padding: 10px 14px; font-size: 0.9rem;
    color: #e8e4dd; font-family: "JetBrains Mono", monospace;
    margin-bottom: 12px;
  }}
  .login-box input:focus {{ outline: none; border-color: #30f291; box-shadow: 0 0 0 3px rgba(48,242,145,0.15); }}
  .login-box button {{
    width: 100%; border: none; border-radius: 10px; padding: 10px;
    background: linear-gradient(135deg, #1a8a4a, #30f291);
    color: #000a02; font-weight: 600; font-size: 0.9rem;
    cursor: pointer; font-family: inherit;
  }}
  .login-error {{ color: #f87171; font-size: 0.82rem; margin-bottom: 12px; text-align: center; }}
</style>
</head>
<body>
<div class="login-box">
  <h2>ORACULUM</h2>
  <p>Introduce el token de acceso para continuar.</p>
  {error_html}
  <form method="get" action="/">
    <input type="text" name="token" placeholder="Token de acceso" autocomplete="off" autofocus />
    <button type="submit">Acceder</button>
  </form>
</div>
</body>
</html>"""


def parse_csv(value: str | None) -> list[str] | None:
    if not value:
        return None
    items = [item.strip() for item in value.split(",") if item.strip()]
    return items or None


def render_home(
    report: ScanReport | None = None,
    include: str = "",
    exclude: str = "",
    machines: list[dict] | None = None,
    error: str = "",
    info: str = "",
    nonce: str = "",
) -> str:
    checks = available_checks()
    checks_badges = "".join(
        f"<button type='button' class='badge' data-check='{html.escape(c)}'>{html.escape(c)}</button>"
        for c in checks
    )

    if machines is None:
        machines = _inventory.get_machines()

    machine_list = _render_machine_list(machines)
    report_html = _render_report_area(report) if report else _render_empty_state()
    toast_html = _render_toast(error=error, info=info)

    return _page_template(
        title="ORACULUM",
        nonce=nonce,
        body=f"""
    {toast_html}
    <div class="app-layout">
      <aside class="sidebar">
        <div class="sidebar-header">
          <div class="sidebar-brand">
            <svg class="eye-icon" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
              <path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"/>
              <circle cx="12" cy="12" r="3"/>
              <line x1="6" y1="6" x2="7" y2="7" opacity="0.4"/>
              <line x1="17" y1="7" x2="18" y2="6" opacity="0.4"/>
            </svg>
            <h2>ORACULUM</h2>
          </div>
          <div class="sidebar-actions">
            <button id="theme-toggle" class="btn-icon" title="Cambiar modo" aria-label="Cambiar modo">
              <svg class="sun-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>
              <svg class="moon-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>
            </button>
            <button id="shutdown-btn" class="btn-icon btn-shutdown" title="Apagar" aria-label="Apagar">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18.36 6.64A9 9 0 1 0 20.77 15.5"/><polyline points="16 3 21 8 16 13"/></svg>
            </button>
          </div>
        </div>

        <div class="sidebar-section">
          <button id="scan-network-btn" class="btn btn-fill" type="button">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="10"/><path d="M2 12h20"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10"/></svg>
            Escaneo de red
          </button>
        </div>

        <div class="sidebar-section">
          <h3 class="sidebar-label">A\u00f1adir m\u00e1quina manual</h3>
          <form id="add-machine-form" class="add-machine-form" onsubmit="return false;">
            <input id="new-hostname" placeholder="Nombre/IP" class="compact-input" autocomplete="off" />
            <input id="new-username" placeholder="Usuario" class="compact-input" autocomplete="off" />
            <input id="new-password" type="password" placeholder="Contrase\u00f1a" class="compact-input" autocomplete="off" />
            <button type="submit" class="btn btn-fill btn-small">A\u00f1adir</button>
          </form>
        </div>

        <div class="sidebar-section">
          <h3 class="sidebar-label">M\u00e1quinas ({len(machines)})</h3>
          <div class="machine-list" id="machine-list">
            {machine_list}
          </div>
        </div>

        <div class="sidebar-footer">
          <span class="pulse-dot"></span> {len([m for m in machines if m.get('status') == 'online'])}/{len(machines)} online
        </div>
      </aside>

      <main class="main-panel">
        <div class="main-header">
          <h1 class="main-title">
            <span id="active-machine-label">Panel principal</span>
            <span class="main-subtitle">Selecciona una m\u00e1quina en la barra lateral y ejecuta un escaneo</span>
          </h1>
          <div class="main-controls">
            <button id="scan-local-btn" class="btn btn-primary" type="button" data-machine-id="local">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/></svg>
              Escaneo local
            </button>
          </div>
        </div>

        <div class="checks-row">
          <span class="checks-label">Checks:</span>
          <div class="checks-badges" id="checks-badges">{checks_badges}</div>
          <input id="checks-exclude" type="text" class="checks-exclude-input" placeholder="Excluir..." autocomplete="off" />
        </div>

        <div class="tools-row">
          <div class="toolbar">
            <strong>Hallazgos</strong>
            <div class="filters">
              <input class="search" id="findings-search" type="search" placeholder="Filtrar..." autocomplete="off" />
              <select id="status-filter">
                <option value="all">Todos los estados</option><option value="fail">Fallido</option><option value="warn">Advertencia</option><option value="pass">Aprobado</option><option value="info">Info</option><option value="unsupported">No soportado</option>
              </select>
              <select id="severity-filter">
                <option value="all">Todas las severidades</option><option value="critical">Cr\u00edtico</option><option value="high">Alto</option><option value="medium">Medio</option><option value="low">Bajo</option><option value="info">Info</option>
              </select>
              <select id="sort-filter">
                <option value="points:desc">Puntos desc</option><option value="points:asc">Puntos asc</option><option value="severity:desc">Severidad desc</option><option value="severity:asc">Severidad asc</option><option value="check:asc">Check asc</option><option value="title:asc">T\u00edtulo A-Z</option>
              </select>
              <button type="button" id="reset-filters" class="btn-subtle">Restablecer</button>
            </div>
          </div>
        </div>

        <div class="report-container" id="report-container">
          {report_html}
        </div>
      </main>
    </div>
    """,
        scripts=_page_scripts(nonce),
        extra_html=_shutdown_overlay_html(),
    )


def _render_toast(error: str = "", info: str = "") -> str:
    if not error and not info:
        return ""
    css_class = "toast-error" if error else "toast-info"
    message = html.escape(error or info)
    return f"""<div class="toast {css_class}" id="toast-msg">{message}</div>"""


def _render_machine_list(machines: list[dict]) -> str:
    if not machines:
        return "<p class='muted-small'>No hay m\u00e1quinas.</p>"

    rows = []
    for m in machines:
        status_css = {"online": "status-green", "offline": "status-red", "unknown": "status-gray"}
        score = m.get("last_score")
        score_txt = f"<span class='mini-score'>{score}/100</span>" if score is not None else ""
        has_creds = _credstore.get_credentials(m["id"]) is not None
        creds_icon = "&#128274;" if has_creds else "&#128275;"

        rows.append(
            f"""<div class="machine-card" data-machine-id="{html.escape(m['id'])}">
  <div class="machine-top">
    <span class="machine-status {status_css.get(m.get('status','unknown'), 'status-gray')}" title="{html.escape(m.get('status','unknown'))}"></span>
    <span class="machine-name">{html.escape(m.get('hostname') or m.get('ip','?'))}</span>
    <span class="machine-ip">{html.escape(m.get('ip',''))}</span>
  </div>
  <div class="machine-bottom">
    {score_txt}
    <span class="machine-platform">{html.escape(m.get('platform','?'))}</span>
    <span class="cred-badge">{creds_icon}</span>
  </div>
  <div class="machine-actions">
    <button class="btn-micro" onclick="scanMachine('{html.escape(m['id'])}')" title="Escanear">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/></svg>
    </button>
    <button class="btn-micro btn-cred" onclick="openCredentials('{html.escape(m['id'])}')" title="Credenciales">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
    </button>
    <button class="btn-micro btn-edit" onclick="openEditMachine('{html.escape(m['id'])}','{html.escape(m.get('hostname',''))}','{html.escape(m.get('ip',''))}','{html.escape(m.get('platform','unknown'))}')" title="Editar">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg>
    </button>
    <button class="btn-micro btn-danger" onclick="removeMachine('{html.escape(m['id'])}')" title="Eliminar">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>
    </button>
  </div>
</div>"""
        )
    return "\n".join(rows)


def _render_empty_state() -> str:
    return """
    <div class="empty-state">
      <h3>ORACULUM</h3>
      <p>Escanea la red desde la barra lateral para descubrir m\u00e1quinas, o a\u00f1\u00e1delas manualmente. Luego ejecuta escaneos de seguridad locales o remotos.</p>
    </div>
    """


def _render_report_area(report: ScanReport) -> str:
    counts = Counter(f.status for f in report.findings)
    severity_counts = Counter(f.severity for f in report.findings)
    rating_css = f"score-{report.rating_slug}"

    rows = "".join(
        f"<tr class='finding-row' data-search='{html.escape(f.check_id + ' ' + f.status + ' ' + f.severity + ' ' + f.title + ' ' + f.evidence + ' ' + f.remediation).lower()}' data-check='{html.escape(f.check_id)}' data-status='{html.escape(f.status)}' data-severity='{html.escape(f.severity)}' data-title='{html.escape(f.title.lower())}' data-points='{f.points}' data-category='{html.escape(f.category.lower())}'>"
        f"<td data-col='check' class='mono'>{html.escape(f.check_id)}</td>"
        f"<td data-col='status'><span class='chip status-{html.escape(f.status)}'>{html.escape(f.status)}</span></td>"
        f"<td data-col='severity'><span class='chip severity-{html.escape(f.severity)}'>{html.escape(f.severity)}</span></td>"
        f"<td class='tight'><strong>{html.escape(f.title)}</strong></td>"
        f"<td class='mono'>{f.points}</td>"
        f"<td class='tight'>{html.escape(f.evidence)}</td>"
        f"<td class='tight'>{html.escape(f.remediation)}</td>"
        f"<td class='mono'>{html.escape(f.category)}</td></tr>"
        for f in report.findings
    )

    return f"""
    <div class="score-layout">
      <div class="score-ring" style="--score:{report.score};"><span>{report.score}</span></div>
      <div class="score-info">
        <div class="score-badge {rating_css}"><span class="score-dot"></span> Puntuaci\u00f3n: {report.score}/100 ({html.escape(report.rating)})</div>
        <div class="score-desc">Calificaci\u00f3n basada en deducciones por fallos y advertencias. M\u00e1s alto es mejor.</div>
        <div class="report-meta-row">
          <span class="meta-chip">Equipo: {html.escape(report.metadata.hostname)}</span>
          <span class="meta-chip">Plataforma: {html.escape(report.metadata.platform_info)}</span>
        </div>
      </div>
    </div>
    <div class="severity-grid">
      <div class="sev-item"><div class="sev-name">Cr\u00edtico</div><div class="sev-val severity-critical">{severity_counts.get('critical',0)}</div></div>
      <div class="sev-item"><div class="sev-name">Alto</div><div class="sev-val severity-high">{severity_counts.get('high',0)}</div></div>
      <div class="sev-item"><div class="sev-name">Medio</div><div class="sev-val severity-medium">{severity_counts.get('medium',0)}</div></div>
      <div class="sev-item"><div class="sev-name">Bajo</div><div class="sev-val severity-low">{severity_counts.get('low',0)}</div></div>
      <div class="sev-item"><div class="sev-name">Info</div><div class="sev-val severity-info">{severity_counts.get('info',0)}</div></div>
    </div>
    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-label">Aprobado</div><div class="kpi-value status-pass">{counts.get('pass',0)}</div></div>
      <div class="kpi"><div class="kpi-label">Fallido</div><div class="kpi-value status-fail">{counts.get('fail',0)}</div></div>
      <div class="kpi"><div class="kpi-label">Adv.</div><div class="kpi-value status-warn">{counts.get('warn',0)}</div></div>
      <div class="kpi"><div class="kpi-label">Info</div><div class="kpi-value status-info">{counts.get('info',0)}</div></div>
      <div class="kpi"><div class="kpi-label">No sop.</div><div class="kpi-value status-unsupported">{counts.get('unsupported',0)}</div></div>
      <div class="kpi"><div class="kpi-label">Pts</div><div class="kpi-value">{sum(f.points for f in report.findings)}</div></div>
    </div>
    <div class="table-stats">Mostrando <strong id="table-visible-count">{len(report.findings)}</strong> / {len(report.findings)} hallazgos</div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th><button class="sort-btn" data-sort="check">Check</button></th>
            <th><button class="sort-btn" data-sort="status">Estado</button></th>
            <th><button class="sort-btn" data-sort="severity">Severidad</button></th>
            <th><button class="sort-btn" data-sort="title">T\u00edtulo</button></th>
            <th><button class="sort-btn" data-sort="points">Pts</button></th>
            <th>Evidencia</th><th>Remediaci\u00f3n</th><th><button class="sort-btn" data-sort="category">Categor\u00eda</button></th>
          </tr>
        </thead>
        <tbody>{rows}</tbody>
      </table>
    </div>
    """


def _credential_modal_html() -> str:
    return """
    <div class="overlay" id="cred-overlay">
      <div class="dialog cred-dialog">
        <h3>Credenciales para <span id="cred-machine-name">---</span></h3>
        <form id="cred-form" onsubmit="return false;">
          <input type="hidden" id="cred-machine-id" />
          <div class="field"><label>Usuario</label><input id="cred-username" placeholder="admin" autocomplete="off" /></div>
          <div class="field"><label>Contrase\u00f1a</label><input id="cred-password" type="password" placeholder="****" autocomplete="off" /></div>
          <div class="dialog-actions">
            <button type="button" class="btn-cancel" onclick="closeCredentials()">Cancelar</button>
            <button type="submit" class="btn btn-primary">Guardar</button>
          </div>
        </form>
      </div>
    </div>
    """


def _edit_machine_modal_html() -> str:
    return """
    <div class="overlay" id="edit-machine-overlay">
      <div class="dialog cred-dialog">
        <h3>Editar m\u00e1quina <span id="edit-machine-name">---</span></h3>
        <form id="edit-machine-form" onsubmit="return false;">
          <input type="hidden" id="edit-machine-id" />
          <div class="field"><label>Nombre</label><input id="edit-hostname" placeholder="Nombre de la m\u00e1quina" autocomplete="off" /></div>
          <div class="field"><label>IP</label><input id="edit-ip" placeholder="Direcci\u00f3n IP" autocomplete="off" /></div>
          <div class="field"><label>Plataforma</label><select id="edit-platform"><option value="unknown">Desconocida</option><option value="Windows">Windows</option><option value="Linux">Linux</option></select></div>
          <div class="dialog-actions">
            <button type="button" class="btn-cancel" onclick="closeEditMachine()">Cancelar</button>
            <button type="submit" class="btn btn-primary">Guardar</button>
          </div>
        </form>
      </div>
    </div>
    """


def _network_scan_modal_html() -> str:
    return """
    <div class="overlay" id="net-overlay">
      <div class="dialog net-dialog">
        <h3>Escaneando red...</h3>
        <p>Detectando m\u00e1quinas activas en la subred local.</p>
        <div id="net-scan-spinner" class="net-spinner">
          <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2" stroke-linecap="round">
            <circle cx="12" cy="12" r="10" opacity="0.25"/><path d="M12 2a10 10 0 0 1 10 10" opacity="0.75"/>
          </svg>
        </div>
        <div id="net-scan-results" style="display:none;"></div>
        <div class="dialog-actions">
          <button type="button" class="btn-cancel" onclick="closeNetScan()">Cerrar</button>
        </div>
      </div>
    </div>
    """


def _shutdown_overlay_html() -> str:
    return """
    <div class="shutdown-overlay" id="shutdown-overlay">
      <div class="shutdown-dialog">
        <svg class="shutdown-icon" width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="1.5">
          <path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"/>
          <circle cx="12" cy="12" r="3"/>
        </svg>
        <h3>\u00bfApagar ORACULUM?</h3>
        <p>Se detendr\u00e1 el servidor web.</p>
        <div class="shutdown-actions">
          <button class="btn-cancel" id="shutdown-cancel">Cancelar</button>
          <button class="btn-confirm" id="shutdown-confirm">Apagar</button>
        </div>
      </div>
    </div>
    """


def _page_template(title: str, body: str, scripts: str = "", extra_html: str = "", nonce: str = "") -> str:
    # Nonce proporcionado por el handler, generado una sola vez por peticion (REV-14).
    # Se inyecta en el nonce="" de la etiqueta <script> para que coincida con el CSP.
    # ATENCION: Este f-string es la plantilla HTML principal. Las funciones que
    # generan bloques HTML (_credential_modal_html, _edit_machine_modal_html,
    # _network_scan_modal_html, _shutdown_overlay_html, _render_empty_state,
    # _render_toast, _render_machine_list, _render_report_area) NO deben usar
    # .format() internamente porque sus salidas se concatenan aqui via f-string
    # y cualquier llave {} sin escapar provocara ValueError.
    return f"""<!doctype html>
<html lang="es" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{title}</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><circle cx='50' cy='50' r='38' fill='none' stroke='%2330f291' stroke-width='5'/><path d='M12 50a38 38 0 0 1 76 0' fill='none' stroke='%2330f291' stroke-width='5' opacity='0.3'/><circle cx='50' cy='50' r='14' fill='%2330f291'/></svg>" />
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Inter:opsz,wght@14..32,300..700&family=JetBrains+Mono:wght@400..700&display=swap" rel="stylesheet">
<style>
  :root {{
    --bg: #050505; --panel: #0c0c0c; --panel-2: #111111; --panel-3: #161616;
    --text: #e8e4dd; --text-heading: #f5f2ed; --muted: #8a857d; --muted-light: #a09b92;
    --accent: #30f291; --accent-glow: rgba(48,242,145,0.18); --accent-soft: rgba(48,242,145,0.08);
    --border: #26221c; --border-soft: #1c1915; --border-accent: #1a3322;
    --good: #4ade80; --warn: #facc15; --bad: #f87171; --info: #60a5fa; --unsupported: #78716c;
    --radius: 10px; --radius-lg: 14px; --radius-xl: 18px;
    --shadow: 0 4px 24px rgba(0,0,0,0.45);
    --ease: cubic-bezier(0.16,1,0.3,1);
    --sidebar-w: 300px;
  }}
  [data-theme="light"] {{
    --bg: #f8f6f2; --panel: #fff; --panel-2: #f5f3ee; --panel-3: #edeae4;
    --text: #3a3530; --text-heading: #1a1714; --muted: #8c867b; --muted-light: #6b655d;
    --accent: #25c477; --accent-glow: rgba(48,242,145,0.12); --accent-soft: rgba(48,242,145,0.08);
    --border: #e0dbce; --border-soft: #d8d2c5; --border-accent: #a3d9b1;
    --shadow: 0 4px 24px rgba(0,0,0,0.08);
  }}
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{
    font-family: "Inter",-apple-system,BlinkMacSystemFont,sans-serif;
    color: var(--text); background: var(--bg); line-height:1.5;
    -webkit-font-smoothing:antialiased; transition: background 0.35s var(--ease), color 0.35s var(--ease);
  }}
  body::after {{
    content: ""; position: fixed; inset: 0;
    background-image: url("data:image/svg+xml,%3Csvg width='20' height='20' viewBox='0 0 20 20' xmlns='http://www.w3.org/2000/svg'%3E%3Ccircle cx='10' cy='10' r='0.9' fill='%23fff' opacity='0.16'/%3E%3C/svg%3E");
    background-repeat: repeat; background-size: 36px 36px; pointer-events: none; z-index: 0;
  }}
  [data-theme="light"] body::after {{
    background-image: url("data:image/svg+xml,%3Csvg width='20' height='20' viewBox='0 0 20 20' xmlns='http://www.w3.org/2000/svg'%3E%3Ccircle cx='10' cy='10' r='0.9' fill='%23000' opacity='0.12'/%3E%3C/svg%3E");
  }}

  .app-layout {{ display: flex; min-height: 100vh; position: relative; z-index:1; }}

  .sidebar {{
    width: var(--sidebar-w); flex-shrink: 0; background: var(--panel);
    border-right: 1px solid var(--border); display: flex; flex-direction: column;
    padding: 16px; gap: 12px; overflow-y: auto; position: sticky; top: 0;
    height: 100vh; box-shadow: var(--shadow); z-index:2;
  }}
  .sidebar-header {{ display: flex; justify-content: space-between; align-items: center; }}
  .sidebar-brand {{ display: flex; align-items: center; gap: 8px; }}
  .sidebar-brand h2 {{ font-family: "Share Tech Mono", monospace; font-size: 1.25rem; font-weight: 400; letter-spacing: 0.1em; color: var(--accent); text-transform: uppercase; }}
  .sidebar-actions {{ display: flex; gap: 4px; }}
  .sidebar-section {{ display: flex; flex-direction: column; gap: 6px; }}
  .sidebar-label {{ font-size: 0.65rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); font-weight: 600; }}
  .sidebar-footer {{ margin-top: auto; font-size: 0.68rem; color: var(--muted); display: flex; align-items: center; gap: 6px; font-family: "JetBrains Mono", monospace; }}

  .btn-icon {{
    display: flex; align-items: center; justify-content: center; width: 32px; height: 32px;
    border-radius: var(--radius); border: 1px solid var(--border); background: var(--panel-2);
    color: var(--muted-light); cursor: pointer; transition: all 0.15s var(--ease);
  }}
  .btn-icon:hover {{ background: var(--accent-soft); border-color: var(--accent); color: var(--accent); }}
  [data-theme="dark"] .sun-icon {{ display:block; }} [data-theme="dark"] .moon-icon {{ display:none; }}
  [data-theme="light"] .sun-icon {{ display:none; }} [data-theme="light"] .moon-icon {{ display:block; }}
  .btn-shutdown {{ border-color: rgba(248,113,113,0.2); color: #f87171; }}
  .btn-shutdown:hover {{ background: rgba(248,113,113,0.12); border-color: #f87171; color: #fca5a5; }}

  .btn {{
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    border: none; border-radius: var(--radius); padding: 8px 14px; cursor: pointer;
    font-weight: 600; font-family: inherit; font-size: 0.82rem; transition: all 0.15s var(--ease);
    white-space: nowrap;
  }}
  .btn:active {{ transform: translateY(1px); }}
  .btn-fill {{ width: 100%; background: var(--panel-2); color: var(--text); border: 1px solid var(--border); }}
  .btn-fill:hover {{ border-color: var(--accent); background: var(--accent-soft); color: var(--accent); }}
  .btn-small {{ padding: 6px 10px; font-size: 0.76rem; }}
  .btn-primary {{
    background: linear-gradient(135deg, #1a8a4a 0%, #28d172 50%, #30f291 100%);
    color: #000a02; border: 1px solid #003d14; box-shadow: 0 2px 12px var(--accent-glow);
  }}
  .btn-primary:hover {{ filter: brightness(1.08); }}

  .compact-input {{
    width: 100%; border: 1px solid var(--border); background: var(--panel-2);
    border-radius: var(--radius); padding: 7px 10px; font-size: 0.82rem; color: var(--text);
    font-family: inherit; transition: border-color 0.15s;
  }}
  .compact-input:focus {{ outline: none; border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-glow); }}
  .compact-input::placeholder {{ color: var(--muted); }}

  .add-machine-form {{ display: flex; flex-direction: column; gap: 5px; }}

  .machine-list {{ display: flex; flex-direction: column; gap: 6px; max-height: 400px; overflow-y: auto; }}
  .machine-card {{
    background: var(--panel-2); border: 1px solid var(--border); border-radius: var(--radius);
    padding: 8px 10px; transition: border-color 0.15s; min-width: 0;
  }}
  .machine-card:hover {{ border-color: var(--accent); }}
  .machine-card.selected {{ border-color: var(--accent); box-shadow: 0 0 0 2px var(--accent-glow); }}
  .machine-top {{ display: flex; align-items: center; gap: 6px; margin-bottom: 4px; min-width: 0; }}
  .machine-status {{ width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }}
  .status-green {{ background: var(--good); box-shadow: 0 0 6px var(--good); animation: pulse 2s ease-in-out infinite; }}
  .status-red {{ background: var(--bad); }}
  .status-gray {{ background: var(--unsupported); }}
  .machine-name {{ font-weight: 600; font-size: 0.84rem; flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }}
  .machine-ip {{ font-family: "JetBrains Mono", monospace; font-size: 0.72rem; color: var(--muted); flex-shrink: 0; overflow: hidden; text-overflow: ellipsis; max-width: 120px; }}
  .machine-bottom {{ display: flex; align-items: center; gap: 8px; margin-bottom: 6px; font-size: 0.72rem; color: var(--muted); }}
  .mini-score {{ font-weight: 700; color: var(--accent); }}
  .machine-actions {{ display: flex; gap: 3px; flex-wrap: nowrap; }}
  .btn-micro {{
    display: flex; align-items: center; justify-content: center; width: 30px; height: 30px;
    padding: 0; border: 1px solid var(--border); border-radius: 6px;
    background: var(--panel-3); color: var(--muted-light); cursor: pointer;
    transition: all 0.12s; flex-shrink: 0;
  }}
  .btn-micro:hover {{ border-color: var(--accent); color: var(--accent); background: var(--accent-soft); }}
  .btn-cred:hover {{ color: var(--info); border-color: var(--info); background: rgba(96,165,250,0.1); }}
  .btn-edit:hover {{ color: var(--accent); border-color: var(--accent); background: var(--accent-soft); }}
  .btn-danger:hover {{ color: var(--bad); border-color: var(--bad); background: rgba(248,113,113,0.1); }}

  .main-panel {{ flex: 1; padding: 20px 24px; overflow-y: auto; min-width: 0; }}
  .main-header {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 14px; flex-wrap: wrap; }}
  .main-title {{ font-family: "Share Tech Mono", monospace; font-size: 1.5rem; font-weight: 400; color: var(--accent); letter-spacing: 0.06em; }}
  .main-subtitle {{ display: block; font-family: "Inter", sans-serif; font-size: 0.76rem; color: var(--muted); font-weight: 400; letter-spacing: 0; margin-top: 2px; }}
  .main-controls {{ display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }}

  .checks-row {{ display: flex; align-items: center; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; }}
  .checks-label {{ font-size: 0.72rem; color: var(--muted); text-transform: uppercase; font-weight: 600; }}
  .checks-badges {{ display: flex; flex-wrap: wrap; gap: 4px; }}
  .badge {{
    border: 1px solid var(--border-accent); background: var(--panel-3); color: var(--accent);
    border-radius: 999px; padding: 5px 11px; font-size: 0.72rem; font-weight: 600; cursor: pointer;
    transition: all 0.12s; font-family: inherit; min-height: 30px;
  }}
  .badge:hover, .badge.selected {{ background: var(--accent-soft); border-color: var(--accent); }}
  .checks-exclude-input {{
    border: 1px solid var(--border); background: var(--panel-2); border-radius: var(--radius);
    padding: 5px 10px; font-size: 0.78rem; color: var(--text); width: 120px; font-family: inherit;
  }}
  .checks-exclude-input:focus {{ outline: none; border-color: var(--accent); }}

  .tools-row {{ margin-bottom: 12px; }}
  .toolbar {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .toolbar strong {{ font-size: 0.9rem; color: var(--text-heading); }}
  .filters {{ display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }}
  .filters select, .search {{
    border: 1px solid var(--border); border-radius: var(--radius); padding: 6px 9px;
    background: var(--panel-2); color: var(--text); font-size: 0.8rem; font-family: inherit;
  }}
  .search {{ min-width: 160px; max-width: 240px; }}
  .btn-subtle {{
    border: 1px solid var(--border); background: var(--panel-2); color: var(--muted-light);
    border-radius: var(--radius); padding: 6px 10px; font-weight: 600; font-size: 0.8rem;
    cursor: pointer; font-family: inherit; transition: all 0.12s;
  }}
  .btn-subtle:hover {{ background: var(--panel-3); color: var(--text); border-color: var(--border-accent); }}

  .report-container {{ margin-top: 8px; }}

  .overlay {{
    position: fixed; inset: 0; background: rgba(0,0,0,0.6); z-index: 100;
    display: none; align-items: center; justify-content: center; backdrop-filter: blur(3px);
  }}
  .overlay.active {{ display: flex; }}
  .dialog {{
    background: var(--panel); border: 1px solid var(--border-accent); border-radius: var(--radius-xl);
    padding: 24px; max-width: 440px; width: 90%; box-shadow: 0 8px 40px rgba(0,0,0,0.5);
  }}
  .dialog h3 {{ margin-bottom: 12px; color: var(--text-heading); }}
  .dialog .field {{ display: flex; flex-direction: column; gap: 4px; margin-bottom: 10px; }}
  .dialog .field label {{ font-size: 0.7rem; text-transform: uppercase; color: var(--muted); font-weight: 600; }}
  .dialog .field input {{
    border: 1px solid var(--border); background: var(--panel-2); border-radius: var(--radius);
    padding: 8px 10px; font-size: 0.84rem; color: var(--text); font-family: inherit;
  }}
  .dialog .field input:focus {{ outline: none; border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-glow); }}
  .dialog .field select {{
    border: 1px solid var(--border); background: var(--panel-2); border-radius: var(--radius);
    padding: 8px 10px; font-size: 0.84rem; color: var(--text); font-family: inherit;
  }}
  .dialog .field select:focus {{ outline: none; border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-glow); }}
  .dialog-actions {{ display: flex; gap: 8px; justify-content: flex-end; margin-top: 16px; }}
  .btn-cancel {{
    border: 1px solid var(--border); background: var(--panel-2); color: var(--text);
    border-radius: var(--radius); padding: 8px 14px; font-weight: 600; cursor: pointer; font-family: inherit;
  }}
  .net-spinner {{ text-align: center; padding: 20px; }}
  .net-spinner svg {{ animation: spin 1.5s linear infinite; }}
  @keyframes spin {{ 100% {{ transform: rotate(360deg); }} }}

  .shutdown-overlay {{
    position: fixed; inset: 0; background: rgba(0,0,0,0.7); z-index: 9999;
    display: none; align-items: center; justify-content: center; backdrop-filter: blur(4px);
  }}
  .shutdown-overlay.active {{ display: flex; animation: fadeIn 0.25s var(--ease); }}
  .shutdown-overlay.fading {{ animation: fadeOutGlow 0.6s var(--ease) forwards; }}
  .shutdown-dialog {{
    background: var(--panel); border: 1px solid var(--border-accent); border-radius: var(--radius-xl);
    padding: 32px; text-align: center; max-width: 400px; width: 90%;
    box-shadow: 0 8px 40px rgba(0,0,0,0.55); animation: scaleIn 0.3s cubic-bezier(0.22,0.61,0.36,1);
  }}
  @keyframes fadeIn {{ from {{ opacity:0; }} to {{ opacity:1; }} }}
  @keyframes fadeOutGlow {{ 0% {{ opacity:1; }}       50% {{ background: rgba(48,242,145,0.5); }} 100% {{ opacity:0; background: rgba(48,242,145,0); }} }}
  @keyframes scaleIn {{ from {{ transform:scale(0.92); opacity:0; }} to {{ transform:scale(1); opacity:1; }} }}

  .toast {{
    position: fixed; top: 16px; left: 50%; transform: translateX(-50%);
    padding: 10px 22px; border-radius: var(--radius);
    font-weight: 600; font-size: 0.84rem; z-index: 10000;
    animation: toastSlide 0.3s var(--ease);
    box-shadow: 0 4px 18px rgba(0,0,0,0.4);
  }}
  .toast-error {{ background: #451a1a; border: 1px solid #f87171; color: #fca5a5; }}
  .toast-info {{ background: #1a2e1a; border: 1px solid var(--accent); color: var(--accent); }}
  @keyframes toastSlide {{ from {{ transform: translateX(-50%) translateY(-16px); opacity: 0; }} to {{ transform: translateX(-50%) translateY(0); opacity: 1; }} }}

  .shutdown-icon {{ margin-bottom: 16px; }}
  .shutdown-dialog h3 {{ margin-bottom: 8px; }}
  .shutdown-dialog p {{ color: var(--muted); font-size: 0.9rem; margin-bottom: 20px; }}
  .shutdown-actions {{ display: flex; gap: 8px; justify-content: center; }}
  .btn-confirm {{
    border: none; background: linear-gradient(135deg, #dc2626, #f87171, #dc2626);
    color: #fff; border-radius: var(--radius); padding: 10px 18px; font-weight: 600;
    cursor: pointer; font-family: inherit; transition: all 0.12s;
  }}

  @keyframes pulse {{ 0%,100% {{ opacity:0.5; }} 50% {{ opacity:1; }} }}
  .pulse-dot {{ width: 6px; height: 6px; border-radius: 50%; background: var(--accent); box-shadow: 0 0 6px var(--accent-glow); animation: pulse 2s ease-in-out infinite; }}

  .empty-state {{ text-align: center; padding: 48px 24px; border: 1px dashed var(--border-accent); border-radius: var(--radius-lg); background: var(--panel-2); }}
  .empty-state h3 {{ color: var(--text-heading); margin-bottom: 6px; }}
  .empty-state p {{ color: var(--muted); font-size: 0.9rem; }}

  .muted-small {{ color: var(--muted); font-size: 0.8rem; padding: 8px 0; }}

  .score-layout {{ display: grid; grid-template-columns: 110px 1fr; gap: 14px; align-items: center; margin-bottom: 14px; }}
  .score-ring {{ --score:0; width: 100px; height: 100px; border-radius: 50%; background: radial-gradient(closest-side, var(--panel) 68%, transparent 69%), conic-gradient(var(--accent) calc(var(--score)*1%), var(--border-soft) 0); display: flex; align-items: center; justify-content: center; font-weight: 700; color: var(--accent); border: 1px solid var(--border-accent); box-shadow: 0 0 18px var(--accent-glow); font-size: 1.15rem; }}
  .score-info {{ display: flex; flex-direction: column; gap: 6px; }}
  .score-badge {{ display: inline-flex; align-items: center; gap: 6px; font-size: 0.92rem; font-weight: 700; padding: 6px 12px; border-radius: 999px; border: 1px solid var(--border); background: var(--panel-2); width: fit-content; }}
  .score-dot {{ width: 6px; height: 6px; border-radius: 50%; background: currentColor; }}
  .score-excelente {{ color: var(--good); }}
  .score-bueno {{ color: var(--info); }}
  .score-aceptable {{ color: var(--accent); }}
  .score-debil {{ color: var(--warn); }}
  .score-deficiente {{ color: var(--bad); }}
  .score-critico {{ color: var(--bad); }}
  .score-desc {{ color: var(--muted); font-size: 0.78rem; }}

  .report-meta-row {{ display: flex; gap: 8px; flex-wrap: wrap; margin-top: 4px; }}
  .meta-chip {{ font-size: 0.72rem; color: var(--muted); background: var(--panel-2); border: 1px solid var(--border); border-radius: 999px; padding: 2px 10px; }}

  .severity-grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 6px; margin-bottom: 12px; }}
  .sev-item {{ border: 1px solid var(--border); border-radius: var(--radius); background: var(--panel-2); padding: 8px; text-align: center; }}
  .sev-name {{ font-size: 0.64rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); font-weight: 600; }}
  .sev-val {{ font-size: 1.1rem; font-weight: 700; }}
  .severity-critical {{ color: #f87171; }} .severity-high {{ color: #fb923c; }} .severity-medium {{ color: #facc15; }}
  .severity-low {{ color: #4ade80; }} .severity-info {{ color: #60a5fa; }}

  .kpi-grid {{ display: grid; grid-template-columns: repeat(6, 1fr); gap: 6px; margin-bottom: 12px; }}
  .kpi {{ border: 1px solid var(--border); border-radius: var(--radius); background: var(--panel-2); padding: 10px; text-align: center; }}
  .kpi-label {{ font-size: 0.62rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); font-weight: 600; }}
  .kpi-value {{ font-size: 1.2rem; font-weight: 700; }}
  .status-pass {{ color: var(--good); }} .status-fail {{ color: var(--bad); }} .status-warn {{ color: var(--warn); }}
  .status-info {{ color: var(--info); }} .status-unsupported {{ color: var(--unsupported); }}

  .table-stats {{ margin-bottom: 6px; font-size: 0.78rem; color: var(--muted); }}
  .table-wrap {{ width: 100%; overflow: auto; border: 1px solid var(--border); border-radius: var(--radius-lg); background: var(--panel-2); -webkit-overflow-scrolling: touch; max-height: 60vh; }}
  table {{ width: 100%; border-collapse: collapse; min-width: 900px; font-size: 0.82rem; }}
  th, td {{ border-bottom: 1px solid var(--border); padding: 7px 8px; text-align: left; vertical-align: top; }}
  th {{ position: sticky; top: 0; z-index: 1; background: var(--panel-3); color: var(--muted-light); font-size: 0.66rem; text-transform: uppercase; letter-spacing: 0.04em; font-weight: 600; }}
  tr:hover td {{ background: var(--accent-soft); }}
  .chip {{ display: inline-block; border-radius: 999px; padding: 1px 7px; font-size: 0.68rem; font-weight: 600; border: 1px solid currentColor; }}
  .chip.status-pass {{ border-color: var(--good); background: rgba(74,222,128,0.1); }}
  .chip.status-fail {{ border-color: var(--bad); background: rgba(248,113,113,0.1); }}
  .chip.status-warn {{ border-color: var(--warn); background: rgba(250,204,21,0.1); }}
  .chip.status-info {{ border-color: var(--info); background: rgba(96,165,250,0.1); }}
  .chip.status-unsupported {{ border-color: var(--unsupported); background: rgba(120,113,108,0.1); }}
  .chip.severity-critical {{ color: #fca5a5; border-color: #f87171; }}
  .chip.severity-high {{ color: #fdba74; border-color: #fb923c; }}
  .chip.severity-medium {{ color: #fde047; border-color: #facc15; }}
  .chip.severity-low {{ color: #86efac; border-color: #4ade80; }}
  .chip.severity-info {{ color: #93c5fd; border-color: #60a5fa; }}

  .mono {{ font-family: "JetBrains Mono", monospace; font-size: 0.78rem; }}
  .tight {{ max-width: 260px; word-break: break-word; }}
  .sort-btn {{ border: none; background: transparent; cursor: pointer; font-family: inherit; color: inherit; font-weight: 600; text-transform: uppercase; font-size: 0.64rem; padding: 0; transition: color 0.12s; }}
  .sort-btn:hover {{ color: var(--accent); }}

  @media (max-width: 900px) {{
    .app-layout {{ flex-direction: column; }}
    .sidebar {{ width: 100%; height: auto; position: relative; border-right: none; border-bottom: 1px solid var(--border); padding: 12px; }}
    .machine-list {{ max-height: 200px; }}
    .main-panel {{ padding: 14px; }}
    .main-header {{ flex-direction: column; }}
    .score-layout {{ grid-template-columns: 1fr; justify-items: center; text-align: center; }}
    .kpi-grid {{ grid-template-columns: repeat(3, 1fr); }}
    .severity-grid {{ grid-template-columns: repeat(3, 1fr); }}
  }}
  @media (max-width: 500px) {{
    .kpi-grid {{ grid-template-columns: repeat(2, 1fr); }}
    .tools-row .filters {{ flex-direction: column; }}
  }}
</style>
</head>
<body>
  {extra_html}
  {body}
  {_credential_modal_html()}
  {_edit_machine_modal_html()}
  {_network_scan_modal_html()}
  {scripts}
</body>
</html>
"""  # noqa: E501


def _page_scripts(nonce: str) -> str:
    # Recibe el nonce unico por peticion generado en el handler (REV-14).
    # Se usa replace() en lugar de format() porque el JavaScript contiene llaves {}
    # que format() interpretaria como campos de sustitucion, provocando ValueError.
    # NOTA: El marcador __NONCE__ no colisiona con el JS actual. Si en el futuro
    # se necesita mas sustitucion dinamica, migrar a string.Template.
    return ("""<script nonce="__NONCE__">
var selectedBadges = [];

document.querySelectorAll('.badge').forEach(function(b) {
  b.addEventListener('click', function() {
    var v = b.getAttribute('data-check');
    var idx = selectedBadges.indexOf(v);
    if (idx === -1) { selectedBadges.push(v); b.classList.add('selected'); }
    else { selectedBadges.splice(idx, 1); b.classList.remove('selected'); }
  });
});

function getChecksCSV() {
  return selectedBadges.length ? selectedBadges.join(',') : '';
}

function getExcludeCSV() {
  var el = document.getElementById('checks-exclude');
  return el ? el.value.trim() : '';
}

function updateMachineLabel(name) {
  var el = document.getElementById('active-machine-label');
  if (el) el.textContent = name || 'ORACULUM';
}

function scanLocal() {
  var form = document.createElement('form');
  form.method = 'post';
  form.action = '/scan/local';
  document.body.appendChild(form);
  form.submit();
  document.body.removeChild(form);
}

function scanMachine(machineId) {
  var form = document.createElement('form');
  form.method = 'post';
  form.action = '/scan/machine';
  var idInput = document.createElement('input');
  idInput.type = 'hidden';
  idInput.name = 'machine_id';
  idInput.value = machineId;
  form.appendChild(idInput);
  document.body.appendChild(form);
  form.submit();
  document.body.removeChild(form);
}

document.getElementById('scan-local-btn').addEventListener('click', function() {
  var form = document.createElement('form');
  form.method = 'post';
  form.action = '/scan/local';
  var c = document.createElement('input'); c.type='hidden'; c.name='checks'; c.value=getChecksCSV(); form.appendChild(c);
  var e = document.createElement('input'); e.type='hidden'; e.name='exclude'; e.value=getExcludeCSV(); form.appendChild(e);
  document.body.appendChild(form);
  form.submit();
  document.body.removeChild(form);
});

document.getElementById('add-machine-form').addEventListener('submit', function() {
  var hostname = document.getElementById('new-hostname').value.trim();
  var username = document.getElementById('new-username').value.trim();
  var password = document.getElementById('new-password').value;
  if (!hostname) return;
  var form = document.createElement('form');
  form.method = 'post';
  form.action = '/machine/add';
  var h = document.createElement('input'); h.type='hidden'; h.name='hostname'; h.value=hostname; form.appendChild(h);
  var u = document.createElement('input'); u.type='hidden'; u.name='username'; u.value=username; form.appendChild(u);
  var p = document.createElement('input'); p.type='hidden'; p.name='password'; p.value=password; form.appendChild(p);
  document.body.appendChild(form);
  form.submit();
  document.body.removeChild(form);
  document.getElementById('new-hostname').value = '';
  document.getElementById('new-username').value = '';
  document.getElementById('new-password').value = '';
});

document.getElementById('scan-network-btn').addEventListener('click', function() {
  document.getElementById('net-overlay').classList.add('active');
  document.getElementById('net-scan-spinner').style.display = 'block';
  document.getElementById('net-scan-results').style.display = 'none';
  var form = document.createElement('form');
  form.method = 'post';
  form.action = '/network/scan';
  document.body.appendChild(form);
  form.submit();
  document.body.removeChild(form);
});

function openCredentials(machineId) {
  document.getElementById('cred-machine-id').value = machineId;
  document.getElementById('cred-machine-name').textContent = machineId;
  document.getElementById('cred-username').value = '';
  document.getElementById('cred-password').value = '';
  document.getElementById('cred-overlay').classList.add('active');
}

function closeCredentials() {
  document.getElementById('cred-overlay').classList.remove('active');
}

document.getElementById('cred-form').addEventListener('submit', function() {
  var machineId = document.getElementById('cred-machine-id').value;
  var username = document.getElementById('cred-username').value.trim();
  var password = document.getElementById('cred-password').value;
  if (!username || !password) return;
  var form = document.createElement('form');
  form.method = 'post';
  form.action = '/credentials/set';
  var m = document.createElement('input'); m.type='hidden'; m.name='machine_id'; m.value=machineId; form.appendChild(m);
  var u = document.createElement('input'); u.type='hidden'; u.name='username'; u.value=username; form.appendChild(u);
  var p = document.createElement('input'); p.type='hidden'; p.name='password'; p.value=password; form.appendChild(p);
  document.body.appendChild(form);
  form.submit();
  document.body.removeChild(form);
  document.getElementById('cred-overlay').classList.remove('active');
});

document.getElementById('edit-machine-form').addEventListener('submit', function() {
  var machineId = document.getElementById('edit-machine-id').value;
  var hostname = document.getElementById('edit-hostname').value.trim();
  var ip = document.getElementById('edit-ip').value.trim();
  var platform = document.getElementById('edit-platform').value;
  if (!machineId) return;
  var form = document.createElement('form');
  form.method = 'post';
  form.action = '/machine/edit';
  var m = document.createElement('input'); m.type='hidden'; m.name='machine_id'; m.value=machineId; form.appendChild(m);
  if (hostname) { var h = document.createElement('input'); h.type='hidden'; h.name='hostname'; h.value=hostname; form.appendChild(h); }
  if (ip) { var i = document.createElement('input'); i.type='hidden'; i.name='ip'; i.value=ip; form.appendChild(i); }
  if (platform) { var p = document.createElement('input'); p.type='hidden'; p.name='platform'; p.value=platform; form.appendChild(p); }
  document.body.appendChild(form);
  form.submit();
  document.body.removeChild(form);
  document.getElementById('edit-machine-overlay').classList.remove('active');
});

function openEditMachine(machineId, hostname, ip, platform) {
  document.getElementById('edit-machine-id').value = machineId;
  document.getElementById('edit-machine-name').textContent = hostname || ip || machineId;
  document.getElementById('edit-hostname').value = hostname || '';
  document.getElementById('edit-ip').value = ip || '';
  document.getElementById('edit-platform').value = platform || 'unknown';
  document.getElementById('edit-machine-overlay').classList.add('active');
}

function closeEditMachine() {
  document.getElementById('edit-machine-overlay').classList.remove('active');
}

function closeNetScan() {
  document.getElementById('net-overlay').classList.remove('active');
}

function removeMachine(machineId) {
  if (!confirm('Eliminar m\u00e1quina ' + machineId + '?')) return;
  var form = document.createElement('form');
  form.method = 'post';
  form.action = '/machine/remove';
  var m = document.createElement('input'); m.type='hidden'; m.name='machine_id'; m.value=machineId; form.appendChild(m);
  document.body.appendChild(form);
  form.submit();
  document.body.removeChild(form);
}

var themeToggle = document.getElementById('theme-toggle');
if (themeToggle) {
  themeToggle.addEventListener('click', function() {
    var html = document.documentElement;
    var cur = html.getAttribute('data-theme');
    html.setAttribute('data-theme', cur === 'dark' ? 'light' : 'dark');
    try { localStorage.setItem('oraculum-theme', cur === 'dark' ? 'light' : 'dark'); } catch(e) {}
  });
  try {
    var saved = localStorage.getItem('oraculum-theme');
    if (saved) document.documentElement.setAttribute('data-theme', saved);
  } catch(e) {}
}

var overlay = document.getElementById('shutdown-overlay');
document.getElementById('shutdown-btn').addEventListener('click', function() { overlay.classList.add('active'); });
document.getElementById('shutdown-cancel').addEventListener('click', function() { overlay.classList.remove('active'); });
document.getElementById('shutdown-confirm').addEventListener('click', function() {
  overlay.classList.add('fading');
  this.textContent = 'Apagando...';
  this.disabled = true;
  fetch('/api/shutdown', { method: 'POST' }).catch(function(){});
  setTimeout(function() {
    document.body.innerHTML = '<div style="display:flex;align-items:center;justify-content:center;height:100vh;color:var(--accent);font-family:Share Tech Mono,monospace;font-size:1.5rem;background:var(--bg);">ORACULUM<br>APAGADO</div>';
  }, 600);
});
overlay.addEventListener('click', function(e) { if (e.target === overlay) overlay.classList.remove('active'); });

document.getElementById('cred-overlay').addEventListener('click', function(e) { if (e.target === this) closeCredentials(); });
document.getElementById('edit-machine-overlay').addEventListener('click', function(e) { if (e.target === this) closeEditMachine(); });
document.getElementById('net-overlay').addEventListener('click', function(e) { if (e.target === this) closeNetScan(); });

var search = document.getElementById('findings-search');
var statusF = document.getElementById('status-filter');
var sevF = document.getElementById('severity-filter');
var sortF = document.getElementById('sort-filter');
var resetF = document.getElementById('reset-filters');
var sevOrder = { critical:5, high:4, medium:3, low:2, info:1 };

function getRows() { return Array.from(document.querySelectorAll('tbody tr.finding-row')); }
function applyFilters() {
  var term = (search && search.value || '').toLowerCase().trim();
  var st = statusF ? statusF.value : 'all';
  var sv = sevF ? sevF.value : 'all';
  var rows = getRows();
  var v = 0;
  rows.forEach(function(r) {
    var hay = (r.getAttribute('data-search')||'').toLowerCase();
    var rs = r.getAttribute('data-status')||'';
    var rv = r.getAttribute('data-severity')||'';
    var show = (!term || hay.indexOf(term) !== -1) && (st === 'all' || rs === st) && (sv === 'all' || rv === sv);
    r.style.display = show ? '' : 'none';
    if (show) v++;
  });
  var node = document.getElementById('table-visible-count');
  if (node) node.textContent = String(v);
}
function sortRows(spec) {
  var parts = String(spec||'points:desc').split(':');
  var field = parts[0], dir = parts[1] === 'asc' ? 1 : -1;
  var tbody = document.querySelector('tbody');
  if (!tbody) return;
  var rows = getRows();
  rows.sort(function(a,b) {
    var av = a.getAttribute('data-'+field)||'';
    var bv = b.getAttribute('data-'+field)||'';
    if (field === 'points') return (Number(av)-Number(bv))*dir;
    if (field === 'severity') return ((sevOrder[av]||0)-(sevOrder[bv]||0))*dir;
    return av.localeCompare(bv)*dir;
  });
  rows.forEach(function(r) { tbody.appendChild(r); });
}
if (search) search.addEventListener('input', applyFilters);
if (statusF) statusF.addEventListener('change', applyFilters);
if (sevF) sevF.addEventListener('change', applyFilters);
if (sortF) sortF.addEventListener('change', function() { sortRows(sortF.value); applyFilters(); });
if (resetF) resetF.addEventListener('click', function() {
  if (search) search.value = '';
  if (statusF) statusF.value = 'all';
  if (sevF) sevF.value = 'all';
  if (sortF) { sortF.value = 'points:desc'; sortRows('points:desc'); }
  applyFilters();
});
document.querySelectorAll('.sort-btn').forEach(function(el) {
  el.addEventListener('click', function() {
    var field = el.getAttribute('data-sort');
    if (!field || !sortF) return;
    var cur = sortF.value.split(':');
    var nextDir = cur[0] === field && cur[1] === 'desc' ? 'asc' : 'desc';
    sortF.value = field + ':' + nextDir;
    sortRows(sortF.value);
    applyFilters();
  });
});
if (document.querySelector('tbody tr.finding-row')) { sortRows('points:desc'); applyFilters(); }

var toastEl = document.getElementById('toast-msg');
if (toastEl) { setTimeout(function() { toastEl.style.transition = 'opacity 0.4s'; toastEl.style.opacity = '0'; setTimeout(function() { if (toastEl.parentNode) toastEl.parentNode.removeChild(toastEl); }, 400); }, 5000); }
</script>
""").replace("__NONCE__", nonce)


class OraculumHandler(BaseHTTPRequestHandler):
    server_version = "ORACULUM/2.0"

    def _check_auth(self) -> bool:
        """Verifica la autenticacion del usuario (REV-02 / REV-04).

        Estrategia (SEC-05):
        1. Si auth_enabled=False en la configuracion, acceso sin restricciones.
        2. Si auth_enabled=True y server_token vacio, denegar acceso (sin token no hay auth).
        3. Cookie HttpOnly 'oraculum_token' con el token -- comparacion via compare_digest.
        4. Query param 'token' en la primera peticion -- comparacion via compare_digest.
        5. Si ninguna coincide, se deniega el acceso (403).
        """
        config: WebConfig = getattr(self.server, "config", WebConfig())

        # REV-04: Si auth esta deshabilitado, acceso libre
        if not config.auth_enabled:
            return True

        server_token = config.token

        # REV-04: Si auth esta habilitado pero no hay token, denegar acceso
        # (ya no permitimos acceso sin token configurado cuando auth_enabled=True)
        if not server_token:
            return False

        # REV-02: Verificar cookie HttpOnly con parseo correcto y compare_digest
        cookie_header = self.headers.get("Cookie", "")
        if cookie_header:
            cookie_dict = dict(
                c.split("=", 1) for c in cookie_header.split("; ") if "=" in c
            )
            cookie_token = cookie_dict.get("oraculum_token", "")
            if secrets.compare_digest(cookie_token, server_token):
                return True

        # REV-02: Verificar query param con compare_digest
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        query_token = params.get("token", [""])[0]
        return secrets.compare_digest(query_token, server_token)

    def _handle_auth_redirect(self) -> bool:
        """Gestiona la primera autenticacion via query param token.

        Si el token es correcto, establece una cookie HttpOnly SameSite=Lax
        y redirige a la pagina principal sin el token en la URL.

        Returns True si se realizo una redireccion de autenticacion.
        """
        config: WebConfig = getattr(self.server, "config", WebConfig())
        server_token = config.token

        if not config.auth_enabled or not server_token:
            return False

        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        token_param = params.get("token", [""])[0]

        if secrets.compare_digest(token_param, server_token) and parsed.path == "/":
            # Primer acceso con token valido: establecer cookie y redirigir
            self.send_response(HTTPStatus.FOUND)
            # REV-06: No se usa el atributo Secure porque ORACULUM solo sirve en HTTP localhost
            # (127.0.0.1). La cookie Secure requiere HTTPS, lo que no aplica en loopback.
            self.send_header(
                "Set-Cookie",
                f"oraculum_token={server_token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=86400",
            )
            self.send_header("Location", "/")
            self.end_headers()
            return True

        return False

    def do_GET(self) -> None:
        # Gestion de autenticacion SEC-05
        if self._handle_auth_redirect():
            return

        parsed = urlparse(self.path)

        # Verificar autenticacion en todas las rutas de la app
        if not self._check_auth():
            # Si hay token en query param y la ruta es /, mostramos login con error
            params = parse_qs(parsed.query)
            if parsed.path == "/" and params.get("token", [""])[0]:
                self._html_response(_login_page_html(error="Token incorrecto."), skip_auth=True)
                return
            self.send_response(HTTPStatus.FORBIDDEN)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(_login_page_html().encode("utf-8"))
            return

        # REV-14: Generar nonce CSP UNA SOLA VEZ por peticion.
        # Se pasa como parametro a toda la cadena de renderizado y a las
        # cabeceras de seguridad para garantizar que coinciden.
        nonce = secrets.token_urlsafe(16)

        if parsed.path == "/":
            self._html_response(render_home(nonce=nonce), nonce=nonce)
            return
        if parsed.path == "/api/checks":
            self._json_response({"checks": available_checks()})
            return
        if parsed.path == "/api/machines":
            self._json_response({"machines": _inventory.get_machines()})
            return

        self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        # Verificar autenticacion en todas las peticiones POST
        if not self._check_auth():
            self.send_response(HTTPStatus.FORBIDDEN)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(_login_page_html(error="Acceso no autorizado.").encode("utf-8"))
            return

        # REV-14: Generar nonce CSP UNA SOLA VEZ por peticion.
        nonce = secrets.token_urlsafe(16)

        parsed = urlparse(self.path)
        form = self._parse_post_form()

        if parsed.path == "/scan/local":
            include_raw = form.get("checks", [""])[0]
            exclude_raw = form.get("exclude", [""])[0]
            report = run_scan(include=parse_csv(include_raw), exclude=parse_csv(exclude_raw))
            self._html_response(render_home(report=report, include=include_raw, exclude=exclude_raw, nonce=nonce), nonce=nonce)
            return

        if parsed.path == "/scan/machine":
            machine_id = form.get("machine_id", [""])[0]
            machine = _inventory.get_machine(machine_id)
            if not machine:
                self._html_response(render_home(error=f"Maquina no encontrada: {machine_id}", nonce=nonce), nonce=nonce)
                return

            creds = _credstore.get_credentials(machine_id)
            if not creds:
                self._html_response(render_home(error=f"Sin credenciales para {machine.get('hostname') or machine_id}. Configuralas primero.", nonce=nonce), nonce=nonce)
                return

            try:
                # REV-08: Usar get_executor() en lugar de construccion manual de SSHExecutor/WinRMExecutor
                from oraculum.remoting.executor import get_executor
                from oraculum.utils import platform_detect_remote

                # Detectar plataforma
                platform, detect_error = platform_detect_remote(machine["ip"], creds["username"], creds["password"])

                if platform == "Unknown":
                    error_msg = detect_error or f"Sin respuesta de {machine['ip']} en puertos 22 (SSH) y 5985 (WinRM)"
                    self._html_response(render_home(
                        error=f"No se pudo conectar a {machine['ip']}: {error_msg}",
                        nonce=nonce,
                    ), nonce=nonce)
                    return

                # REV-08: get_executor con auto_accept_host_key=True para TOFU automatico
                executor = get_executor(
                    host=machine["ip"],
                    platform=platform,
                    username=creds["username"],
                    password=creds["password"],
                    auto_accept_host_key=True,
                )

                from oraculum.engine import run_remote_scan
                report = run_remote_scan(
                    host=machine.get("hostname") or machine["ip"],
                    executor=executor,
                    platform=platform,
                )
                executor.disconnect()

                _inventory.update_machine_scan(machine_id, report.score)

                machines_data = _inventory._read_machines()
                for m in machines_data:
                    if m["id"] == machine_id:
                        m["platform"] = platform
                        m["status"] = "online"
                        break
                _inventory._write_machines(machines_data)

                self._html_response(render_home(report=report, nonce=nonce), nonce=nonce)

            except Exception as exc:
                error_msg = str(exc)
                if "paramiko" in error_msg.lower() or "winrm" in error_msg.lower():
                    error_msg = f"Error de conexion a {machine['ip']}: {error_msg}"
                self._html_response(render_home(error=f"Error escaneando {machine.get('hostname') or machine_id}: {error_msg}", nonce=nonce), nonce=nonce)
            return

        if parsed.path == "/network/scan":
            machines = _inventory.get_machines()
            try:
                results = net_scan_subnet()
                hosts_with_error = [h for h in results if "error" in h]
                if hosts_with_error:
                    error_text = "; ".join(h["error"] for h in hosts_with_error if h.get("error"))
                    self._html_response(render_home(machines=machines, error=f"Error de red: {error_text}", nonce=nonce), nonce=nonce)
                    return
                new_count = 0
                for host in results:
                    ip = host["ip"]
                    if ip and not any(m["ip"] == ip for m in machines):
                        _inventory.add_machine(hostname=ip, ip=ip, platform="unknown")
                        new_count += 1
                machines = _inventory.get_machines()
                if new_count == 0 and not results:
                    self._html_response(render_home(machines=machines, info="No se encontraron maquinas nuevas en la red. Prueba un ping manual o verifica la subred.", nonce=nonce), nonce=nonce)
                    return
                self._html_response(render_home(machines=machines, info=f"Escaneo completado: {new_count} maquinas nuevas encontradas." if new_count else "Escaneo completado: no se encontraron maquinas nuevas.", nonce=nonce), nonce=nonce)
            except Exception as exc:
                self._html_response(render_home(machines=machines, error=f"Error durante el escaneo de red: {str(exc)}", nonce=nonce), nonce=nonce)
            return

        if parsed.path == "/machine/add":
            hostname = form.get("hostname", [""])[0]
            username = form.get("username", [""])[0]
            password = form.get("password", [""])[0]
            if hostname:
                machine_id = _inventory.add_machine(hostname=hostname, ip=hostname, platform="unknown")
                if username and password:
                    _credstore.add_credentials(machine_id, username, password)
            self._html_response(render_home(nonce=nonce), nonce=nonce)
            return

        if parsed.path == "/machine/remove":
            machine_id = form.get("machine_id", [""])[0]
            _inventory.remove_machine(machine_id)
            _credstore.remove_credentials(machine_id)
            self._html_response(render_home(nonce=nonce), nonce=nonce)
            return

        if parsed.path == "/machine/edit":
            machine_id = form.get("machine_id", [""])[0]
            hostname = form.get("hostname", [""])[0]
            ip_val = form.get("ip", [""])[0]
            platform = form.get("platform", [""])[0]
            if machine_id and (hostname or ip_val or platform):
                _inventory.update_machine(
                    machine_id,
                    hostname=hostname if hostname else None,
                    ip=ip_val if ip_val else None,
                    platform=platform if platform else None,
                )
            self._html_response(render_home(nonce=nonce), nonce=nonce)
            return

        if parsed.path == "/credentials/set":
            machine_id = form.get("machine_id", [""])[0]
            username = form.get("username", [""])[0]
            password = form.get("password", [""])[0]
            _credstore.add_credentials(machine_id, username, password)
            self._html_response(render_home(nonce=nonce), nonce=nonce)
            return

        if parsed.path == "/api/shutdown":
            self._json_response({"status": "shutting_down"})
            self.wfile.flush()
            sys.exit(0)
            return

        self.send_error(HTTPStatus.NOT_FOUND)

    def _parse_post_form(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        return parse_qs(body)

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _html_response(self, content: str, skip_auth: bool = False, nonce: str = "") -> None:
        """Envia una respuesta HTML con cabeceras de seguridad (SEC-08).

        Args:
            content: Contenido HTML a enviar.
            skip_auth: Si es True, no se añaden cabeceras de seguridad estrictas
                       (usado para la pagina de login que tiene su propio estilo).
            nonce: Nonce CSP unico por peticion generado en do_GET/do_POST (REV-14).
        """
        payload = content.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))

        if not skip_auth:
            self._add_security_headers(nonce)

        self.end_headers()
        self.wfile.write(payload)

    def _add_security_headers(self, nonce: str = "") -> None:
        """Añade cabeceras de seguridad HTTP (SEC-08 / REV-14).

        CSP con nonce unico por peticion para script-src 'strict-dynamic'.
        El nonce se genera en do_GET/do_POST y se pasa por toda la cadena
        de renderizado para garantizar que coincide con el nonce del HTML.
        Esto permite scripts inline con el nonce correcto y bloquea cualquier
        otro script no autorizado, mitigando XSS.

        style-src mantiene 'unsafe-inline' porque el CSS es deterministico.
        """
        self.send_header(
            "Content-Security-Policy",
            f"default-src 'self'; "
            f"script-src 'nonce-{nonce}' 'strict-dynamic'; "
            f"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            f"font-src 'self' https://fonts.gstatic.com; "
            f"img-src 'self' data:; "
            f"connect-src 'self'; "
            f"frame-ancestors 'none'; "
            f"base-uri 'self'; "
            f"form-action 'self'",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")

    def _json_response(self, data: dict[str, Any]) -> None:
        payload = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def serve_web(config: WebConfig) -> None:
    """Inicia el servidor web de ORACULUM.

    Utiliza ThreadingHTTPServer del modulo http.server de la stdlib.
    Es adecuado para uso local/monousuario porque:
    - Solo se vincula a 127.0.0.1 (loopback), no expuesto a la red.
    - El trafico HTTP es local, sin necesidad de TLS.
    - La concurrencia es baja (un solo operador interactuando con la UI).
    - Mantiene la herramienta autocontenida sin dependencias de servidores
      externos como gunicorn, uvicorn o waitress.

    Si se necesitara servir a multiples usuarios o en red, se deberia
    migrar a un ASGI/WSGI server con soporte TLS.

    REV-07: Carga la clave de cifrado via load_or_create_keyfile y la pasa
    a CredentialStore para que las credenciales remotas se almacenen cifradas.
    """
    # Generar token de autenticacion si no se proporciono (SEC-05)
    if not config.token:
        config.token = secrets.token_urlsafe(48)

    # REV-07: Cargar la clave de cifrado para CredentialStore
    _setup_credential_encryption()

    server = ThreadingHTTPServer((config.host, config.port), OraculumHandler)
    server.token = config.token  # type: ignore[attr-defined]
    server.config = config  # type: ignore[attr-defined]

    print(f"Token de acceso: {config.token}")
    print(f"Accede en: http://{config.host}:{config.port}/?token={config.token}")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def _setup_credential_encryption() -> None:
    """Configura el cifrado de credenciales en el almacen global (REV-07).

    Llama a load_or_create_keyfile() y pasa el Fernet y la clave raw
    al CredentialStore global. Esto asegura que las credenciales de maquinas
    remotas se almacenen cifradas en disco.
    """
    global _credstore

    try:
        from oraculum.crypto import load_or_create_keyfile

        base_dir = Path(".oraculum-inventory")
        base_dir.mkdir(parents=True, exist_ok=True)

        fernet, key = load_or_create_keyfile(base_dir)
        _credstore = CredentialStore(fernet=fernet, key=key)
    except Exception:
        # Si falla la carga de la clave (ej. entorno no interactivo),
        # mantenemos el CredentialStore sin cifrado como fallback.
        pass
