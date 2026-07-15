from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from oraculum.models import ScanReport

DEFAULT_HISTORY_DIR = ".oraculum-history"


@dataclass(slots=True)
class Snapshot:
    """Instantanea ligera de un informe en el historial local.

    No almacena el informe completo sino solo los datos necesarios para
    listar y mostrar la linea de tiempo: ruta al archivo, ID unico,
    timestamp, puntuacion, calificacion y hostname.
    """

    path: Path
    snapshot_id: str
    created_at: str
    score: int
    rating: str
    hostname: str


def history_dir() -> Path:
    """Obtiene el directorio de historial desde la variable de entorno o default.

    Usa ORACULUM_HISTORY_DIR si esta definida; en caso contrario usa
    .oraculum-history en el directorio de trabajo actual.

    Returns:
        Path al directorio de historial.
    """
    raw = os.getenv("ORACULUM_HISTORY_DIR", DEFAULT_HISTORY_DIR)
    return Path(raw)


def ensure_history_dir() -> Path:
    """Asegura que el directorio de historial existe y lo devuelve.

    Crea el directorio (y sus padres) si no existen, usando mkdir con
    exist_ok=True para ser idempotente.

    Returns:
        Path al directorio de historial garantizado que existe.
    """
    target = history_dir()
    target.mkdir(parents=True, exist_ok=True)
    return target


def save_snapshot(report: ScanReport, label: str | None = None) -> Path:
    """Guarda un informe de escaneo como instantanea JSON en el historial.

    Genera un nombre de archivo unico con timestamp UTC, hostname saneado
    y etiqueta opcional. El formato es YYYYMMDDTHHMMSSffffffZ_host_label.json.

    Args:
        report: Informe de escaneo completo a guardar.
        label: Etiqueta opcional para identificar la instantanea (ej. "pre-patch").

    Returns:
        Path al archivo JSON guardado.
    """
    target = ensure_history_dir()
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    safe_host = _safe_fragment(report.metadata.hostname)
    safe_label = _safe_fragment(label) if label else "scan"
    snapshot_id = f"{stamp}_{safe_host}_{safe_label}"
    path = target / f"{snapshot_id}.json"
    path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return path


def list_snapshots(limit: int | None = None) -> list[Snapshot]:
    """Lista las instantaneas del historial, del mas reciente al mas antiguo.

    Carga cada archivo JSON del directorio de historial, extrae los metadatos
    minimos y devuelve objetos Snapshot ligeros. Los archivos corruptos o
    ilegibles se omiten silenciosamente.

    Args:
        limit: Numero maximo de instantaneas a devolver. None = todas.

    Returns:
        Lista de Snapshot ordenada por fecha descendente (mas reciente primero).
    """
    target = ensure_history_dir()
    files = sorted(target.glob("*.json"), reverse=True)
    if limit is not None:
        files = files[:limit]

    snapshots: list[Snapshot] = []
    for path in files:
        report = _load_report(path)
        if report is None:
            continue
        snapshots.append(
            Snapshot(
                path=path,
                snapshot_id=path.stem,
                created_at=report.metadata.scanned_at,
                score=report.score,
                rating=report.rating,
                hostname=report.metadata.hostname,
            )
        )
    return snapshots


def load_snapshot_by_id(snapshot_id: str) -> ScanReport:
    """Carga un informe completo desde el historial por su ID de instantanea.

    Args:
        snapshot_id: Identificador unico de la instantanea (nombre sin .json).

    Returns:
        ScanReport reconstruido desde el archivo JSON.

    Raises:
        FileNotFoundError: Si el archivo no existe.
        ValueError: Si el contenido no es un diccionario JSON valido.
    """
    path = ensure_history_dir() / f"{snapshot_id}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Invalid snapshot format: {path}")
    return ScanReport.from_dict(data)


def latest_two_reports() -> tuple[ScanReport, ScanReport] | None:
    """Obtiene los dos informes mas recientes del historial para comparacion.

    Devuelve una tupla (anterior, mas_reciente) para usar con compare_reports.
    El mas antiguo va primero siguiendo la convencion before/after.

    Returns:
        Tupla (reporte_anterior, reporte_mas_reciente) o None si hay menos
        de dos instantaneas validas.
    """
    snapshots = list_snapshots(limit=2)
    if len(snapshots) < 2:
        return None

    newest = _load_report(snapshots[0].path)
    previous = _load_report(snapshots[1].path)
    if newest is None or previous is None:
        return None
    return previous, newest


def _safe_fragment(value: str | None) -> str:
    """Convierte una cadena arbitraria en un fragmento seguro para nombres de archivo.

    Elimina caracteres no alfanumericos (excepto guion y subrayado), colapsa
    guiones multiples y recorta guiones en los extremos. Si el resultado
    queda vacio, devuelve 'unknown'.

    Args:
        value: Cadena de entrada a sanear, o None.

    Returns:
        Fragmento de texto seguro para usar en nombres de archivo.
    """
    text = (value or "unknown").strip().lower()
    cleaned = "".join(ch if ch.isalnum() or ch in {"-", "_"} else "-" for ch in text)
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    return cleaned.strip("-") or "unknown"


def _load_report(path: Path) -> ScanReport | None:
    """Carga un informe JSON desde disco con manejo tolerante de errores.

    A diferencia de load_report, esta funcion no lanza excepciones: si el
    archivo esta corrupto, no es JSON valido o no se puede leer, devuelve
    None. Esto permite que list_snapshots omita entradas danadas sin
    interrumpir la operacion.

    Args:
        path: Ruta al archivo JSON de informe.

    Returns:
        ScanReport si el archivo es valido, None en caso contrario.
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
    if not isinstance(data, dict):
        return None
    return ScanReport.from_dict(data)
