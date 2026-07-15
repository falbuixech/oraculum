from __future__ import annotations

import textwrap
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from oraculum.models import ScanReport


def write_pdf(report: ScanReport, output_path: Path) -> None:
    """Genera un informe PDF a partir de un ScanReport usando ReportLab.

    Incluye pagina de portada con metadatos, tabla de hallazgos por
    severidad, desglose de puntuacion, tabla de hallazgos tecnicos
    (maximo 40 filas) y secciones de comandos y aviso legal.

    Args:
        report: Informe de escaneo completo.
        output_path: Ruta donde se escribira el archivo PDF.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)

    doc = SimpleDocTemplate(str(output_path), pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm)
    styles = getSampleStyleSheet()
    h1 = styles["Heading1"]
    h2 = styles["Heading2"]
    body = styles["BodyText"]
    body.leading = 14
    small = ParagraphStyle("Small", parent=body, fontSize=9, leading=12, textColor=colors.HexColor("#3F4C5A"))

    duration = (
        f"{report.metadata.duration_seconds:.3f}s"
        if report.metadata.duration_seconds is not None
        else "n/a"
    )

    story = [
        Paragraph("ORACULUM - Informe de Auditor\u00eda de Seguridad", h1),
        Paragraph(
            f"Host: <b>{report.metadata.hostname}</b> | Plataforma: <b>{report.metadata.platform_info}</b> | "
            f"Fecha: <b>{report.metadata.scanned_at}</b> | Duraci\u00f3n: <b>{duration}</b>",
            body,
        ),
        Paragraph(f"Puntuaci\u00f3n Global: <b>{report.score}/100</b> ({report.rating})", h2),
        Spacer(1, 4 * mm),
    ]

    severity_rows = [["Severidad", "Cantidad"]]
    for level in ["critical", "high", "medium", "low", "info"]:
        count = sum(1 for f in report.findings if f.severity == level)
        severity_rows.append([level.capitalize(), str(count)])

    severity_table = Table(severity_rows, colWidths=[60 * mm, 24 * mm])
    severity_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1F3A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#CBD3DC")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ]
        )
    )
    story.extend([Paragraph("Hallazgos por Severidad", h2), severity_table, Spacer(1, 5 * mm)])

    if report.scoring is not None:
        story.append(Paragraph("Desglose de Puntuaci\u00f3n", h2))
        story.append(
            Paragraph(
                f"Puntuaci\u00f3n base: <b>{report.scoring.base_score}</b> | "
                f"Deducci\u00f3n total: <b>{report.scoring.total_deduction}</b> | "
                f"Puntuaci\u00f3n final: <b>{report.scoring.final_score}</b> | "
                f"Calificaci\u00f3n: <b>{report.scoring.rating_label}</b>",
                body,
            )
        )
        score_rows = [["Severidad", "Bruto", "L\u00edmite", "Limitado"]]
        for level in ["critical", "high", "medium", "low", "info"]:
            score_rows.append(
                [
                    level.capitalize(),
                    str(report.scoring.deductions_by_severity.get(level, 0)),
                    str(report.scoring.caps_by_severity.get(level, 0)),
                    str(report.scoring.capped_deductions_by_severity.get(level, 0)),
                ]
            )
        score_table = Table(score_rows, colWidths=[35 * mm, 22 * mm, 22 * mm, 24 * mm])
        score_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1F3A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#CBD3DC")),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ]
            )
        )
        story.extend([score_table, Spacer(1, 5 * mm)])

    story.append(Paragraph("Detalles T\u00e9cnicos", h2))
    rows = [["Verificaci\u00f3n", "Severidad", "Estado", "T\u00edtulo", "Correcci\u00f3n Recomendada"]]
    for finding in report.findings[:40]:
        rows.append(
            [
                finding.check_id,
                finding.severity,
                finding.status,
                _clip(finding.title, 48),
                _clip(finding.remediation, 72),
            ]
        )

    table = Table(rows, colWidths=[22 * mm, 18 * mm, 16 * mm, 58 * mm, 64 * mm])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EEF2F7")),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#D4DDE8")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(table)
    story.append(Spacer(1, 5 * mm))

    story.append(Paragraph("Ejemplos de Comandos", h2))
    story.append(Paragraph("- sudo apt update && sudo apt upgrade", small))
    story.append(Paragraph("- sudo ufw status verbose", small))
    story.append(Paragraph("- sudo systemctl disable <service>.service", small))
    story.append(Paragraph("- sudo ss -lntup", small))
    story.append(Spacer(1, 5 * mm))

    story.append(Paragraph("Aviso Legal / Uso Seguro", h2))
    story.append(
        Paragraph(
            "ORACULUM est\u00e1 destinado a evaluaciones defensivas autorizadas en sistemas de su propiedad o "
            "sobre los que tiene permiso expl\u00edcito para auditar. No realiza explotaci\u00f3n ni operaciones de ataque activo.",
            small,
        )
    )

    doc.build(story)


def _clip(text: str, width: int) -> str:
    """Recorta y envuelve texto a un ancho maximo para celdas de tabla PDF.

    Usa textwrap para partir el texto en lineas de 'width' caracteres y
    las une con <br/> para que ReportLab las renderice como saltos de linea.
    Limita a 3 lineas para evitar celdas excesivamente altas.

    Args:
        text: Texto a recortar.
        width: Ancho maximo en caracteres por linea.

    Returns:
        Texto envuelto con <br/> o cadena vacia si textwrap no produce lineas.
    """
    wrapped = textwrap.wrap(text, width=width)
    if not wrapped:
        return ""
    return "<br/>".join(wrapped[:3])
