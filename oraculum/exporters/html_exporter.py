from __future__ import annotations

import html
from collections import Counter

from oraculum.models import Finding, ScanReport

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def to_html(report: ScanReport) -> str:
    """Genera un informe HTML completo y autocontenido a partir de un ScanReport.

    Incluye CSS embebido con diseño responsive, secciones de resumen,
    desglose de puntuacion, hallazgos por severidad, correcciones
    recomendadas y aviso legal. El HTML no requiere dependencias externas.

    Args:
        report: Informe de escaneo completo con hallazgos y scoring.

    Returns:
        Cadena HTML completa lista para servir o guardar como archivo.
    """
    duration = (
        f"{report.metadata.duration_seconds:.3f}s"
        if report.metadata.duration_seconds is not None
        else "n/a"
    )
    status_counts = Counter(f.status for f in report.findings)
    severity_counts = Counter(f.severity for f in report.findings)

    grouped: dict[str, list[Finding]] = {level: [] for level in SEVERITY_ORDER}
    for finding in report.findings:
        grouped.setdefault(finding.severity, []).append(finding)

    severity_blocks = "".join(_severity_section(level, grouped.get(level, [])) for level in SEVERITY_ORDER)
    scoring_block = _scoring_breakdown(report)

    return f"""<!doctype html>
<html lang='en'>
<head>
  <meta charset='utf-8' />
  <meta name='viewport' content='width=device-width, initial-scale=1' />
  <title>ORACULUM - Informe de Auditor\u00eda de Seguridad</title>
  <style>
    :root {{
      --ink: #16202a;
      --slate: #526170;
      --paper: #f4f7fb;
      --card: #ffffff;
      --accent: #0c4a7d;
      --accent-soft: #dce8f5;
      --critical: #b00020;
      --high: #d1431f;
      --medium: #b7791f;
      --low: #2f855a;
      --info: #2b6cb0;
      --border: #d7e0ea;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: "Source Sans 3", "Segoe UI", Tahoma, sans-serif; color: var(--ink); background: linear-gradient(140deg, #f7f9fc 0%, #edf3f9 55%, #e7eef7 100%); }}
    .wrap {{ max-width: 1200px; margin: 24px auto; padding: 0 16px; }}
    .hero {{ background: linear-gradient(150deg, #0d3f66 0%, #155384 65%, #1f6aa6 100%); color: #fff; border-radius: 16px; padding: 24px; box-shadow: 0 12px 30px rgba(12, 44, 73, .18); }}
    .hero h1 {{ margin: 0 0 6px; font-size: 1.8rem; }}
    .hero p {{ margin: 4px 0; color: #e7f2fc; }}
    .grid {{ display: grid; grid-template-columns: repeat(4, minmax(150px, 1fr)); gap: 12px; margin-top: 14px; }}
    .metric {{ background: rgba(255,255,255,.11); border: 1px solid rgba(255,255,255,.22); border-radius: 12px; padding: 10px 12px; }}
    .metric .k {{ font-size: .8rem; opacity: .86; text-transform: uppercase; }}
    .metric .v {{ font-size: 1.36rem; font-weight: 700; }}
    .section {{ background: var(--card); border: 1px solid var(--border); border-radius: 14px; margin-top: 14px; padding: 16px; box-shadow: 0 4px 14px rgba(17, 40, 63, .05); }}
    h2 {{ margin: 0 0 12px; font-size: 1.2rem; color: #103a5f; }}
    .summary {{ display: grid; grid-template-columns: repeat(5, minmax(120px, 1fr)); gap: 10px; }}
    .pill {{ border-radius: 999px; padding: 2px 10px; font-size: .8rem; font-weight: 700; display: inline-block; }}
    .critical {{ background: #ffe4ea; color: var(--critical); }}
    .high {{ background: #ffe8e0; color: var(--high); }}
    .medium {{ background: #fff2df; color: var(--medium); }}
    .low {{ background: #e3f5ea; color: var(--low); }}
    .info {{ background: #e3eefc; color: var(--info); }}
    .finding {{ border: 1px solid var(--border); border-radius: 12px; padding: 12px; margin-top: 10px; background: #fff; }}
    .muted {{ color: var(--slate); }}
    code {{ background: #f2f6fb; border: 1px solid #e3eaf3; border-radius: 6px; padding: 1px 6px; }}
    ul {{ margin: 0; padding-left: 18px; }}
    .disclaimer {{ font-size: .9rem; color: #445564; }}
    @media (max-width: 900px) {{ .grid {{ grid-template-columns: repeat(2, minmax(120px, 1fr)); }} .summary {{ grid-template-columns: repeat(2, minmax(120px, 1fr)); }} }}
  </style>
</head>
<body>
  <div class='wrap'>
    <section class='hero'>
      <h1>ORACULUM - Informe de Auditor\u00eda de Seguridad</h1>
      <p>Resumen Ejecutivo para la evaluaci\u00f3n autorizada de la postura de seguridad local.</p>
      <p>Host: <strong>{html.escape(report.metadata.hostname)}</strong> | Plataforma: <strong>{html.escape(report.metadata.platform_info)}</strong></p>
      <p>Fecha del an\u00e1lisis: <strong>{html.escape(report.metadata.scanned_at)}</strong> | Duraci\u00f3n: <strong>{duration}</strong> | Perfil: <strong>{html.escape(report.metadata.scan_profile or 'workstation')}</strong></p>
      <div class='grid'>
        <div class='metric'><div class='k'>Puntuaci\u00f3n Global</div><div class='v'>{report.score}/100</div></div>
        <div class='metric'><div class='k'>Calificaci\u00f3n de Riesgo</div><div class='v'>{html.escape(report.rating)}</div></div>
        <div class='metric'><div class='k'>Hallazgos</div><div class='v'>{len(report.findings)}</div></div>
        <div class='metric'><div class='k'>Fallos</div><div class='v'>{status_counts.get('fail', 0)}</div></div>
      </div>
    </section>

    <section class='section'>
      <h2>Hallazgos por Severidad</h2>
      <div class='summary'>
        <div><span class='pill critical'>Cr\u00edtico</span><div>{severity_counts.get('critical', 0)}</div></div>
        <div><span class='pill high'>Alto</span><div>{severity_counts.get('high', 0)}</div></div>
        <div><span class='pill medium'>Medio</span><div>{severity_counts.get('medium', 0)}</div></div>
        <div><span class='pill low'>Bajo</span><div>{severity_counts.get('low', 0)}</div></div>
        <div><span class='pill info'>Info</span><div>{severity_counts.get('info', 0)}</div></div>
      </div>
    </section>

    <section class='section'>
      <h2>Desglose de Puntuaci\u00f3n</h2>
      {scoring_block}
    </section>

    <section class='section'>
      <h2>Detalles T\u00e9cnicos</h2>
      {severity_blocks}
    </section>

    <section class='section'>
      <h2>Correcciones Recomendadas</h2>
      <ul>
        {_top_fixes(report)}
      </ul>
    </section>

    <section class='section'>
      <h2>Ejemplos de Comandos</h2>
      <ul>
        <li><code>sudo apt update && sudo apt upgrade</code></li>
        <li><code>sudo ufw status verbose</code></li>
        <li><code>sudo ss -lntup</code></li>
        <li><code>sudo systemctl list-unit-files --type=service --state=enabled</code></li>
        <li><code>sudo chmod o-w &lt;path&gt;</code></li>
      </ul>
    </section>

    <section class='section'>
      <h2>Aviso Legal / Uso Seguro</h2>
      <p class='disclaimer'>ORACULUM est\u00e1 dise\u00f1ado para auditor\u00edas de seguridad defensivas en sistemas de su propiedad o sobre los que tiene autorizaci\u00f3n expl\u00edcita para evaluar. La herramienta realiza verificaciones locales de solo lectura y no incluye c\u00f3digo de explotaci\u00f3n ni comportamiento de escaneo agresivo.</p>
    </section>
  </div>
</body>
</html>
"""


def _severity_section(level: str, findings: list[Finding]) -> str:
    """Genera el bloque HTML de hallazgos para un nivel de severidad.

    Cada hallazgo se renderiza como un articulo con titulo, pill de
    severidad, evidencia y correccion recomendada. Si no hay hallazgos,
    muestra un mensaje informativo.

    Args:
        level: Nivel de severidad (critical, high, medium, low, info).
        findings: Hallazgos de ese nivel de severidad.

    Returns:
        Fragmento HTML con la seccion de hallazgos.
    """
    if not findings:
        return f"<h3>{level.capitalize()}</h3><p class='muted'>Sin hallazgos.</p>"

    blocks = [f"<h3>{level.capitalize()} ({len(findings)})</h3>"]
    for finding in findings:
        blocks.append(
            "<article class='finding'>"
            f"<div><strong>{html.escape(finding.title)}</strong> <span class='pill {html.escape(finding.severity)}'>{html.escape(finding.severity)}</span></div>"
            f"<div class='muted'>Verificaci\u00f3n: {html.escape(finding.check_id)} | Estado: {html.escape(finding.status)} | Categor\u00eda: {html.escape(finding.category)} | Puntos: {finding.points}</div>"
            f"<p><strong>Evidencia:</strong> {html.escape(finding.evidence)}</p>"
            f"<p><strong>Correcci\u00f3n recomendada:</strong> {html.escape(finding.remediation)}</p>"
            "</article>"
        )
    return "".join(blocks)


def _top_fixes(report: ScanReport) -> str:
    """Extrae las 10 principales correcciones recomendadas del informe.

    Ordena los hallazgos fail/warn por severidad y puntos, deduplica
    remediaciones identicas y devuelve una lista HTML.

    Args:
        report: Informe de escaneo completo.

    Returns:
        Fragmento HTML con elementos <li> de correcciones unicas.
    """
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    status_rank = {"fail": 0, "warn": 1, "pass": 2, "info": 3, "unsupported": 4}
    risky = [f for f in report.findings if f.status in {"fail", "warn"}]
    risky = sorted(
        risky,
        key=lambda finding: (
            status_rank.get(finding.status, 99),
            severity_rank.get(finding.severity, 99),
            -finding.points,
            finding.check_id,
        ),
    )
    if not risky:
        return "<li>No se requiere correcci\u00f3n inmediata seg\u00fan los hallazgos actuales.</li>"

    seen: set[str] = set()
    items: list[str] = []
    for finding in risky:
        if finding.remediation in seen:
            continue
        seen.add(finding.remediation)
        items.append(f"<li>{html.escape(finding.remediation)}</li>")
        if len(items) >= 10:
            break
    return "".join(items)


def _scoring_breakdown(report: ScanReport) -> str:
    """Genera el bloque HTML con el desglose de puntuacion por severidad.

    Muestra puntuacion base, deduccion total, puntuacion final y una tabla
    con deducciones brutas, limites y deducciones aplicadas por nivel.

    Args:
        report: Informe de escaneo completo.

    Returns:
        Fragmento HTML con el desglose de puntuacion.
    """
    if report.scoring is None:
        return "<p class='muted'>Desglose de puntuaci\u00f3n no disponible en este informe.</p>"
    rows: list[str] = []
    for level in SEVERITY_ORDER:
        raw = report.scoring.deductions_by_severity.get(level, 0)
        cap = report.scoring.caps_by_severity.get(level, 0)
        used = report.scoring.capped_deductions_by_severity.get(level, 0)
        rows.append(
            f"<tr><td>{html.escape(level)}</td><td>{raw}</td><td>{cap}</td><td>{used}</td></tr>"
        )
    return (
        "<p>"
        f"Puntuaci\u00f3n base: <strong>{report.scoring.base_score}</strong> | "
        f"Deducci\u00f3n total: <strong>{report.scoring.total_deduction}</strong> | "
        f"Puntuaci\u00f3n final: <strong>{report.scoring.final_score}</strong> | "
        f"Etiqueta de calificaci\u00f3n: <strong>{html.escape(report.scoring.rating_label)}</strong>"
        "</p>"
        "<table style='width:100%; border-collapse:collapse;'>"
        "<thead><tr><th style='text-align:left'>Severidad</th><th style='text-align:left'>Deducci\u00f3n bruta</th>"
        "<th style='text-align:left'>L\u00edmite</th><th style='text-align:left'>Deducci\u00f3n limitada</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )
