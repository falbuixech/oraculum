from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

Severity = Literal["critical", "high", "medium", "low", "info"]
Status = Literal["pass", "fail", "warn", "info", "unsupported"]
MachineStatus = Literal["online", "offline", "unknown"]


@dataclass(slots=True)
class Machine:
    """Representa una maquina fisica o virtual auditada por ORACULUM.

    Almacena la identidad de red, el estado de conectividad y la fecha/resultado
    del ultimo escaneo para permitir seguimiento historico y re-escanear.
    """

    id: str
    hostname: str
    ip: str
    platform: str
    status: MachineStatus = "unknown"
    last_scanned: str | None = None
    last_score: int | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Machine:
        return cls(
            id=str(data.get("id", "")),
            hostname=str(data.get("hostname", "")),
            ip=str(data.get("ip", "")),
            platform=str(data.get("platform", "unknown")),
            status=str(data.get("status", "unknown")),
            last_scanned=str(data["last_scanned"]) if data.get("last_scanned") else None,
            last_score=int(data["last_score"]) if isinstance(data.get("last_score"), (int, float)) else None,
        )


@dataclass(slots=True)
class ScoringBreakdown:
    """Desglose completo del sistema de puntuacion de seguridad.

    Calcula deducciones por severidad aplicando limites (caps) que evitan
    que una categoria domine la puntuacion global, y produce una etiqueta
    de calificacion legible.
    """

    base_score: int
    deductions_by_severity: dict[str, int]
    caps_by_severity: dict[str, int]
    capped_deductions_by_severity: dict[str, int]
    total_deduction: int
    final_score: int
    rating_label: str
    rating_slug: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScoringBreakdown:
        return cls(
            base_score=int(data.get("base_score", 100)),
            deductions_by_severity={
                str(k): int(v) for k, v in dict(data.get("deductions_by_severity", {})).items()
            },
            caps_by_severity={str(k): int(v) for k, v in dict(data.get("caps_by_severity", {})).items()},
            capped_deductions_by_severity={
                str(k): int(v) for k, v in dict(data.get("capped_deductions_by_severity", {})).items()
            },
            total_deduction=int(data.get("total_deduction", 0)),
            final_score=int(data.get("final_score", 100)),
            rating_label=str(data.get("rating_label", "Excellent")),
            rating_slug=str(data.get("rating_slug", "")),
        )


@dataclass(slots=True)
class Finding:
    """Hallazgo individual de auditoria de seguridad.

    Cada Finding documenta una comprobacion concreta (check) y su resultado:
    titulo, severidad, estado, evidencia, remediacion sugerida, puntos de
    penalizacion y referencias externas opcionales. Es la unidad atomica
    de informacion que produce cada check de ORACULUM.
    """

    check_id: str
    title: str
    severity: Severity
    status: Status
    category: str
    evidence: str
    remediation: str
    points: int = 0
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        refs_raw = data.get("references", [])
        references = [str(item) for item in refs_raw] if isinstance(refs_raw, list) else []
        points_raw = data.get("points", 0)
        points = points_raw if isinstance(points_raw, int) else 0
        return cls(
            check_id=str(data.get("check_id", "unknown")),
            title=str(data.get("title", "Untitled finding")),
            severity=str(data.get("severity", "info")),
            status=str(data.get("status", "info")),
            category=str(data.get("category", "general")),
            evidence=str(data.get("evidence", "")),
            remediation=str(data.get("remediation", "")),
            points=points,
            references=references,
        )


@dataclass(slots=True)
class ScanMetadata:
    """Metadatos del escaneo: host, plataforma, duracion, perfil y timestamp UTC.

    Proporciona el contexto operativo de un escaneo: que equipo se audito, bajo
    que sistema operativo, cuanto tiempo tomo, que perfil se uso y la fecha/hora
    exacta (UTC) del analisis.
    """

    hostname: str
    platform_info: str
    duration_seconds: float | None = None
    scan_profile: str | None = None
    scanned_at: str = field(
        default_factory=lambda: datetime.now(UTC).isoformat(timespec="seconds")
    )

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["distro"] = data.pop("platform_info")
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScanMetadata:
        duration = data.get("duration_seconds")
        duration_value = float(duration) if isinstance(duration, (int, float)) else None
        platform_info = str(data.get("distro", data.get("platform_info", "Unknown")))
        return cls(
            hostname=str(data.get("hostname", "unknown")),
            platform_info=platform_info,
            duration_seconds=duration_value,
            scan_profile=str(data["scan_profile"]) if "scan_profile" in data and data["scan_profile"] is not None else None,
            scanned_at=str(data.get("scanned_at", datetime.now(UTC).isoformat(timespec="seconds"))),
        )


@dataclass(slots=True)
class ScanReport:
    """Informe completo de escaneo de seguridad.

    Agrupa los metadatos del escaneo, los checks ejecutados, los hallazgos
    encontrados, la puntuacion, la calificacion y el desglose opcional del
    scoring. Es el objeto raiz que se serializa/exporta a todos los formatos.
    """

    metadata: ScanMetadata
    selected_checks: list[str]
    findings: list[Finding]
    score: int
    rating: str
    rating_slug: str = ""
    scoring: ScoringBreakdown | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScanReport:
        metadata_raw = data.get("metadata", {})
        metadata = ScanMetadata.from_dict(metadata_raw if isinstance(metadata_raw, dict) else {})

        findings_raw = data.get("findings", [])
        findings = [
            Finding.from_dict(item) for item in findings_raw if isinstance(item, dict)
        ]

        selected_raw = data.get("selected_checks", [])
        selected_checks = [str(item) for item in selected_raw] if isinstance(selected_raw, list) else []

        score_raw = data.get("score", 0)
        score = score_raw if isinstance(score_raw, int) else 0

        scoring = (
            ScoringBreakdown.from_dict(data["scoring"])
            if isinstance(data.get("scoring"), dict)
            else None
        )
        rating_slug_val = str(data.get("rating_slug", ""))
        if not rating_slug_val and scoring is not None:
            rating_slug_val = scoring.rating_slug

        return cls(
            metadata=metadata,
            selected_checks=selected_checks,
            findings=findings,
            score=score,
            rating=str(data.get("rating", "Critical")),
            rating_slug=rating_slug_val,
            scoring=scoring,
        )
