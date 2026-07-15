from __future__ import annotations

import json

from oraculum.models import ScanReport


def to_json(report: ScanReport, pretty: bool = True) -> str:
    """Serializa un ScanReport a JSON.

    Args:
        report: Informe de escaneo a serializar.
        pretty: Si True, usa indent=2 y sort_keys para legibilidad.

    Returns:
        Cadena JSON con el informe serializado.
    """
    if pretty:
        return json.dumps(report.to_dict(), indent=2, sort_keys=True)
    return json.dumps(report.to_dict())
