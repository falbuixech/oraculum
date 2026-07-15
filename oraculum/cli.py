from __future__ import annotations

import json
import webbrowser
from contextlib import suppress
from pathlib import Path
from typing import Annotated

import typer
from rich import box
from rich.console import Console
from rich.table import Table

from oraculum import __version__
from oraculum.compare import compare_reports, load_report
from oraculum.engine import available_checks, run_scan
from oraculum.exporters.html_exporter import to_html
from oraculum.exporters.json_exporter import to_json
from oraculum.exporters.markdown_exporter import to_markdown
from oraculum.exporters.sarif_exporter import to_sarif
from oraculum.history import (
    latest_two_reports,
    list_snapshots,
    load_snapshot_by_id,
    save_snapshot,
)
from oraculum.models import ScanReport
from oraculum.profiles import available_profiles
from oraculum.webapp import WebConfig, serve_web

app = typer.Typer(help="ORACULUM - Remote security posture auditor")
history_app = typer.Typer(help="Gestionar instant\u00e1neas del historial de auditor\u00eda")
app.add_typer(history_app, name="history")
console = Console()


def _split_csv(values: str | None) -> list[str] | None:
    """Convierte una cadena separada por comas en una lista de valores.

    Util para procesar opciones CLI como --checks y --exclude que aceptan
    multiples valores separados por coma. Elimina espacios en blanco y
    entradas vacias.

    Args:
        values: Cadena con valores separados por comas, o None.

    Returns:
        Lista de strings recortados, o None si values es None/vacio.
    """
    if not values:
        return None
    return [item.strip() for item in values.split(",") if item.strip()]


def _render_terminal(
    report_json: bool,
    report_md: bool,
    report_html: bool,
    report_pdf: bool,
    report_sarif: bool,
    output: Path | None,
    report: ScanReport,
    summary_only: bool,
    quiet: bool,
) -> None:
    """Renderiza el informe de escaneo en el formato seleccionado.

    Soporta salida a terminal (tabla Rich), JSON, Markdown, HTML, PDF y
    SARIF. El PDF requiere dependencia opcional (reportlab). Si se
    especifica --output, guarda a archivo; si no, imprime en consola.

    Args:
        report_json: Si True, exporta como JSON.
        report_md: Si True, exporta como Markdown.
        report_html: Si True, exporta como HTML.
        report_pdf: Si True, exporta como PDF.
        report_sarif: Si True, exporta como SARIF.
        output: Ruta de archivo de salida (requerido para PDF).
        report: Informe de escaneo a renderizar.
        summary_only: Si True, omite tabla de hallazgos en terminal.
        quiet: Si True, omite sugerencias de remediacion.

    Raises:
        typer.BadParameter: Si se usa --pdf sin --output, o si reportlab
            no esta instalado.
    """
    if report_json:
        payload = to_json(report)
    elif report_md:
        payload = to_markdown(report)
    elif report_html:
        payload = to_html(report)
    elif report_pdf:
        payload = ""
    elif report_sarif:
        payload = to_sarif(report)
    else:
        payload = ""

    if report_pdf:
        if output is None:
            raise typer.BadParameter("--output es obligatorio con --pdf.")
        # Lazy import de write_pdf: reportlab es dependencia opcional (DEP-01)
        try:
            from oraculum.exporters.pdf_exporter import write_pdf
        except ImportError:
            raise typer.BadParameter(
                "Para exportar PDF instala: pip install oraculum[pdf]"
            ) from None
        write_pdf(report, output)
        console.print(f"Informe escrito en {output}")
        return

    if report_json or report_md or report_html or report_sarif:
        if output:
            output.write_text(payload, encoding="utf-8")
            console.print(f"Informe escrito en {output}")
        else:
            console.print(payload)
        return

    if not summary_only:
        table = Table(title="Hallazgos de ORACULUM", box=box.SIMPLE_HEAVY)
        table.add_column("Check")
        table.add_column("Estado")
        table.add_column("Severidad")
        table.add_column("T\u00edtulo")
        table.add_column("Puntos", justify="right")

        for finding in report.findings:
            table.add_row(
                finding.check_id,
                finding.status,
                finding.severity,
                finding.title,
                str(finding.points),
            )

        console.print(table)
    console.print(f"Puntuaci\u00f3n: {report.score}/100 ({report.rating})")
    if report.scoring is not None:
        sev_order = ["critical", "high", "medium", "low", "info"]
        summary = []
        for sev in sev_order:
            raw = report.scoring.deductions_by_severity.get(sev, 0)
            cap = report.scoring.caps_by_severity.get(sev, 0)
            used = report.scoring.capped_deductions_by_severity.get(sev, 0)
            summary.append(f"{sev} {used}/{cap} (bruto {raw})")
        console.print(
            "Desglose de puntuaci\u00f3n: "
            f"base {report.scoring.base_score} | "
            f"deducci\u00f3n {report.scoring.total_deduction} | "
            f"final {report.scoring.final_score} | "
            + "; ".join(summary)
        )

    if not quiet:
        fixes = _top_remediations(report, limit=5)
        if fixes:
            console.print("Principales remediaciones:")
            for item in fixes:
                console.print(f"- {item}")

    if output:
        output.write_text(to_json(report), encoding="utf-8")
        console.print(f"Informe JSON escrito en {output}")


def _top_remediations(report: ScanReport, limit: int = 5) -> list[str]:
    """Extrae las principales correcciones unicas del informe para CLI.

    Ordena los hallazgos fail/warn por severidad (critico primero),
    deduplica remediaciones identicas y devuelve hasta 'limit' elementos.
    Usada por _render_terminal para mostrar sugerencias al usuario.

    Args:
        report: Informe de escaneo completo.
        limit: Numero maximo de remediaciones a devolver (defecto 5).

    Returns:
        Lista de cadenas con correcciones unicas ordenadas por prioridad.
    """
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    status_rank = {"fail": 0, "warn": 1, "pass": 2, "info": 3, "unsupported": 4}
    risky = [f for f in report.findings if f.status in {"fail", "warn"}]
    ordered = sorted(
        risky,
        key=lambda finding: (
            status_rank.get(finding.status, 99),
            severity_rank.get(finding.severity, 99),
            -finding.points,
            finding.check_id,
        ),
    )
    unique: list[str] = []
    seen: set[str] = set()
    for finding in ordered:
        text = finding.remediation.strip()
        if not text or text in seen:
            continue
        seen.add(text)
        unique.append(text)
        if len(unique) >= limit:
            break
    return unique


@app.command()
def scan(
    json_output: Annotated[bool, typer.Option("--json", help="Imprimir/exportar informe como JSON")] = False,
    md_output: Annotated[bool, typer.Option("--md", help="Imprimir/exportar informe como Markdown")] = False,
    html_output: Annotated[bool, typer.Option("--html", help="Imprimir/exportar informe como HTML")] = False,
    pdf_output: Annotated[bool, typer.Option("--pdf", help="Exportar informe como PDF")] = False,
    sarif_output: Annotated[bool, typer.Option("--sarif", help="Imprimir/exportar informe como SARIF")] = False,
    output: Annotated[Path | None, typer.Option("--output", help="Ruta del archivo de salida")] = None,
    save_history: Annotated[
        bool, typer.Option("--save-history/--no-save-history", help="Guardar instant\u00e1nea en el historial local")
    ] = False,
    label: Annotated[str | None, typer.Option("--label", help="Etiqueta opcional para la instant\u00e1nea")] = None,
    profile: Annotated[
        str, typer.Option("--profile", help="Perfil de escaneo: workstation, server, minimal")
    ] = "workstation",
    checks: Annotated[str | None, typer.Option("--checks", help="Checks a incluir, separados por coma")] = None,
    exclude: Annotated[str | None, typer.Option("--exclude", help="Checks a excluir, separados por coma")] = None,
    summary: Annotated[bool, typer.Option("--summary", help="Mostrar solo el resumen de puntuaci\u00f3n")] = False,
    quiet: Annotated[
        bool, typer.Option("--quiet", help="Ocultar sugerencias de remediaci\u00f3n en la salida de terminal")
    ] = False,
) -> None:
    """Ejecutar checks de auditoria de seguridad local.

    Ejecuta todos los checks disponibles (o los seleccionados via --checks/
    --exclude) aplicando el perfil indicado, y renderiza el resultado en el
    formato solicitado. Opcionalmente guarda una instantanea en el historial
    local para seguimiento temporal de la postura de seguridad.
    """
    output_modes = [json_output, md_output, html_output, pdf_output, sarif_output]
    if sum(1 for mode in output_modes if mode) > 1:
        raise typer.BadParameter("Usar solo un modo de salida entre --json, --md, --html, --pdf, --sarif.")

    if profile not in available_profiles():
        raise typer.BadParameter(
            f"Perfil desconocido '{profile}'. Perfiles disponibles: {', '.join(available_profiles())}"
        )

    include_checks = _split_csv(checks)
    exclude_checks = _split_csv(exclude)

    report = run_scan(include=include_checks, exclude=exclude_checks, profile=profile)

    if save_history:
        path = save_snapshot(report, label=label)
        console.print(f"Instant\u00e1nea guardada: {path}")

    _render_terminal(
        report_json=json_output,
        report_md=md_output,
        report_html=html_output,
        report_pdf=pdf_output,
        report_sarif=sarif_output,
        output=output,
        report=report,
        summary_only=summary,
        quiet=quiet,
    )


@app.command()
def info() -> None:
    """Mostrar metadatos del proyecto y checks disponibles.

    Muestra la version de ORACULUM, descripcion, lista de checks registrados
    y perfiles de escaneo disponibles. Util para verificar que modulos estan
    correctamente instalados y detectables.
    """
    table = Table(title="Info de ORACULUM", box=box.SIMPLE)
    table.add_column("Campo")
    table.add_column("Valor")
    table.add_row("Versi\u00f3n", __version__)
    table.add_row("Descripci\u00f3n", "Auditor de postura de seguridad remoto con puntuaci\u00f3n, hallazgos y gu\u00eda de remediaci\u00f3n.")
    table.add_row("Checks", ", ".join(available_checks()))
    table.add_row("Perfiles", ", ".join(available_profiles()))
    console.print(table)


@app.command()
def version() -> None:
    """Mostrar version de la CLI de ORACULUM.

    Imprime el numero de version (definido en oraculum/__init__.py) para
    verificacion de instalacion y compatibilidad.
    """
    console.print(__version__)


@app.command()
def web(
    host: Annotated[str, typer.Option("--host", help="Host de enlace")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="Puerto de enlace")] = 8765,
    open_browser: Annotated[
        bool, typer.Option("--open-browser/--no-open-browser", help="Abrir navegador autom\u00e1ticamente")
    ] = True,
) -> None:
    """Ejecutar interfaz web local para ORACULUM.

    Arranca un servidor HTTP local (Bottle) que proporciona dashboard web
    con escaneo local y remoto, descubrimiento de red, visualizacion de
    hallazgos y exportacion de informes. Por defecto escucha en
    http://127.0.0.1:8765.

    La interfaz web incluye funcionalidad de escaneo de red remoto.
    """
    url = f"http://{host}:{port}/"
    console.print(f"[*] Iniciando ORACULUM Web en {url}")
    console.print("Presiona Ctrl+C para detener.")
    if open_browser:
        with suppress(Exception):
            webbrowser.open(url)
    serve_web(WebConfig(host=host, port=port))


@app.command()
def compare(
    baseline: Annotated[Path, typer.Argument(help="Ruta al informe JSON de referencia")],
    current: Annotated[Path, typer.Argument(help="Ruta al informe JSON actual")],
    json_output: Annotated[bool, typer.Option("--json", help="Emitir comparaci\u00f3n como JSON")] = False,
    output: Annotated[Path | None, typer.Option("--output", help="Escribir resultado de comparaci\u00f3n en archivo")] = None,
) -> None:
    """Comparar dos informes JSON de ORACULUM.

    Carga dos informes de escaneo y muestra un resumen comparativo con
    puntuaciones, delta de cambio, riesgos nuevos y riesgos resueltos.
    Util para medir el progreso de remediacion entre dos fechas.
    """
    before = load_report(baseline)
    after = load_report(current)
    result = compare_reports(before, after)

    payload = {
        "before_score": result.before_score,
        "after_score": result.after_score,
        "score_delta": result.score_delta,
        "new_risks_count": len(result.new_risks),
        "resolved_risks_count": len(result.resolved_risks),
        "new_risks": [item.to_dict() for item in result.new_risks],
        "resolved_risks": [item.to_dict() for item in result.resolved_risks],
    }

    if json_output:
        data = json.dumps(payload, indent=2)
        if output:
            output.write_text(data, encoding="utf-8")
            console.print(f"Comparaci\u00f3n escrita en {output}")
        else:
            console.print(data)
        return

    table = Table(title="Comparaci\u00f3n de ORACULUM", box=box.SIMPLE_HEAVY)
    table.add_column("M\u00e9trica")
    table.add_column("Valor")
    table.add_row("Puntuaci\u00f3n referencia", str(result.before_score))
    table.add_row("Puntuaci\u00f3n actual", str(result.after_score))
    table.add_row("Delta de puntuaci\u00f3n", f"{result.score_delta:+d}")
    table.add_row("Nuevos riesgos", str(len(result.new_risks)))
    table.add_row("Riesgos resueltos", str(len(result.resolved_risks)))
    console.print(table)

    if result.new_risks:
        console.print("[bold red]Nuevos riesgos:[/bold red]")
        for finding in result.new_risks[:10]:
            console.print(f"- [{finding.check_id}] {finding.title} ({finding.severity}/{finding.status})")

    if result.resolved_risks:
        console.print("[bold green]Riesgos resueltos:[/bold green]")
        for finding in result.resolved_risks[:10]:
            console.print(f"- [{finding.check_id}] {finding.title} ({finding.severity}/{finding.status})")


@history_app.command("save")
def history_save(
    profile: Annotated[
        str, typer.Option("--profile", help="Perfil de escaneo: workstation, server, minimal")
    ] = "workstation",
    checks: Annotated[str | None, typer.Option("--checks", help="Checks a incluir, separados por coma")] = None,
    exclude: Annotated[str | None, typer.Option("--exclude", help="Checks a excluir, separados por coma")] = None,
    label: Annotated[str | None, typer.Option("--label", help="Etiqueta opcional para la instant\u00e1nea")] = None,
) -> None:
    """Ejecutar escaneo y guardar una nueva instantanea en el historial.

    Realiza un escaneo completo con los checks y perfil especificados, y
    guarda el resultado en .oraculum-history/ para seguimiento temporal.
    Muestra la puntuacion obtenida tras guardar.
    """
    if profile not in available_profiles():
        raise typer.BadParameter(
            f"Perfil desconocido '{profile}'. Perfiles disponibles: {', '.join(available_profiles())}"
        )
    report = run_scan(include=_split_csv(checks), exclude=_split_csv(exclude), profile=profile)
    path = save_snapshot(report, label=label)
    console.print(f"Instant\u00e1nea guardada: {path}")
    console.print(f"Puntuaci\u00f3n: {report.score}/100 ({report.rating})")


@history_app.command("list")
def history_list(
    limit: Annotated[int, typer.Option("--limit", min=1, max=200, help="M\u00e1x. instant\u00e1neas a listar")] = 20,
) -> None:
    """Listar instantaneas del historial almacenadas.

    Muestra una tabla con ID de instantanea, hostname, fecha, puntuacion
    y calificacion de las ultimas N instantaneas guardadas. Si no hay
    ninguna, sugiere ejecutar 'oraculum history save'.
    """
    snapshots = list_snapshots(limit=limit)
    table = Table(title="Historial de ORACULUM", box=box.SIMPLE_HEAVY)
    table.add_column("ID Instant\u00e1nea")
    table.add_column("Equipo")
    table.add_column("Escaneado")
    table.add_column("Puntuaci\u00f3n")
    table.add_column("Calificaci\u00f3n")

    for snap in snapshots:
        table.add_row(snap.snapshot_id, snap.hostname, snap.created_at, str(snap.score), snap.rating)
    console.print(table)
    if not snapshots:
        console.print("No se encontraron instant\u00e1neas. Ejecuta `oraculum history save` primero.")


@history_app.command("show")
def history_show(
    snapshot_id: Annotated[str, typer.Argument(help="ID de instant\u00e1nea de `oraculum history list`")],
    json_output: Annotated[bool, typer.Option("--json", help="Imprimir instant\u00e1nea como JSON")] = False,
    md_output: Annotated[bool, typer.Option("--md", help="Imprimir instant\u00e1nea como Markdown")] = False,
    html_output: Annotated[bool, typer.Option("--html", help="Imprimir instant\u00e1nea como HTML")] = False,
    pdf_output: Annotated[bool, typer.Option("--pdf", help="Exportar instant\u00e1nea como PDF")] = False,
    sarif_output: Annotated[bool, typer.Option("--sarif", help="Imprimir instant\u00e1nea como SARIF")] = False,
    output: Annotated[Path | None, typer.Option("--output", help="Ruta de salida para la instant\u00e1nea exportada")] = None,
) -> None:
    """Mostrar una instantanea del historial almacenada.

    Carga el informe completo desde el historial y lo renderiza en el
    formato solicitado (terminal, JSON, Markdown, HTML, PDF o SARIF).
    """
    output_modes = [json_output, md_output, html_output, pdf_output, sarif_output]
    if sum(1 for mode in output_modes if mode) > 1:
        raise typer.BadParameter("Usar solo un modo de salida entre --json, --md, --html, --pdf, --sarif.")

    report = load_snapshot_by_id(snapshot_id)
    _render_terminal(
        report_json=json_output,
        report_md=md_output,
        report_html=html_output,
        report_pdf=pdf_output,
        report_sarif=sarif_output,
        output=output,
        report=report,
        summary_only=False,
        quiet=False,
    )


@history_app.command("trend")
def history_trend(
    limit: Annotated[int, typer.Option("--limit", min=2, max=200, help="N\u00famero de instant\u00e1neas recientes")] = 20,
) -> None:
    """Mostrar tendencia de puntuacion en instantaneas recientes.

    Muestra una tabla cronologica con puntuaciones y deltas entre
    instantaneas consecutivas. Permite visualizar si la postura de
    seguridad mejora o empeora en el tiempo. Requiere al menos 2
    instantaneas.
    """
    snapshots = list_snapshots(limit=limit)
    if len(snapshots) < 2:
        console.print("Se necesitan al menos dos instant\u00e1neas. Ejecuta `oraculum history save` varias veces.")
        return

    ordered = list(reversed(snapshots))
    table = Table(title="Tendencia de ORACULUM", box=box.SIMPLE_HEAVY)
    table.add_column("#", justify="right")
    table.add_column("ID Instant\u00e1nea")
    table.add_column("Puntuaci\u00f3n", justify="right")
    table.add_column("Delta", justify="right")
    table.add_column("Calificaci\u00f3n")

    prev_score: int | None = None
    for idx, snap in enumerate(ordered, start=1):
        delta = "-"
        if prev_score is not None:
            diff = snap.score - prev_score
            delta = f"{diff:+d}"
        table.add_row(str(idx), snap.snapshot_id, str(snap.score), delta, snap.rating)
        prev_score = snap.score
    console.print(table)


@history_app.command("compare-latest")
def history_compare_latest(
    json_output: Annotated[bool, typer.Option("--json", help="Emitir comparaci\u00f3n como JSON")] = False,
) -> None:
    """Comparar las dos ultimas instantaneas del historial.

    Atajo para comparar los dos escaneos mas recientes sin necesidad de
    especificar rutas de archivo. Muestra puntuaciones, delta, riesgos
    nuevos y riesgos resueltos. Requiere al menos 2 instantaneas validas.
    """
    pair = latest_two_reports()
    if pair is None:
        console.print("Se necesitan al menos dos instant\u00e1neas v\u00e1lidas para comparar.")
        return

    before, after = pair
    result = compare_reports(before, after)
    payload = {
        "before_score": result.before_score,
        "after_score": result.after_score,
        "score_delta": result.score_delta,
        "new_risks_count": len(result.new_risks),
        "resolved_risks_count": len(result.resolved_risks),
        "new_risks": [item.to_dict() for item in result.new_risks],
        "resolved_risks": [item.to_dict() for item in result.resolved_risks],
    }

    if json_output:
        console.print(json.dumps(payload, indent=2))
        return

    table = Table(title="Comparaci\u00f3n de \u00daltimas Instant\u00e1neas", box=box.SIMPLE_HEAVY)
    table.add_column("M\u00e9trica")
    table.add_column("Valor")
    table.add_row("Puntuaci\u00f3n referencia", str(result.before_score))
    table.add_row("Puntuaci\u00f3n actual", str(result.after_score))
    table.add_row("Delta de puntuaci\u00f3n", f"{result.score_delta:+d}")
    table.add_row("Nuevos riesgos", str(len(result.new_risks)))
    table.add_row("Riesgos resueltos", str(len(result.resolved_risks)))
    console.print(table)


if __name__ == "__main__":
    app()
