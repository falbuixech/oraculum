#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$APP_DIR"

# Si el .venv ya existe, usar su Python directamente
if [ -f ".venv/bin/python" ]; then
    if [ $# -eq 0 ]; then
        .venv/bin/python -m oraculum.cli web
    else
        .venv/bin/python -m oraculum.cli "$@"
    fi
    exit 0
fi

# Buscar Python para crear el .venv (portable en carpeta app, o sistema)
PYTHON_BIN=""
if [ -f "$APP_DIR/python/bin/python3" ]; then
    PYTHON_BIN="$APP_DIR/python/bin/python3"
elif [ -f "$APP_DIR/python/bin/python" ]; then
    PYTHON_BIN="$APP_DIR/python/bin/python"
elif [ -f "$APP_DIR/python3/bin/python3" ]; then
    PYTHON_BIN="$APP_DIR/python3/bin/python3"
elif command -v python3 &>/dev/null; then
    PYTHON_BIN="python3"
elif command -v python &>/dev/null; then
    PYTHON_BIN="python"
else
    echo "[ERROR] No se encontro Python."
    echo "Opcion 1: coloca python en la carpeta python/ de la app"
    echo "Opcion 2: instala Python 3.11+ en el sistema"
    exit 1
fi

echo "[INFO] Usando Python: $PYTHON_BIN"
echo "[INFO] Creando entorno virtual..."
"$PYTHON_BIN" -m venv .venv 2>/dev/null || {
    echo "[INFO] venv no disponible, usando virtualenv..."
    "$PYTHON_BIN" -m virtualenv .venv 2>/dev/null || {
        echo "[ERROR] Fallo al crear el entorno virtual."
        exit 1
    }
}
echo "[INFO] Instalando dependencias..."
.venv/bin/python -m pip install --disable-pip-version-check -e ".[remote]" --quiet 2>/dev/null

if [ $# -eq 0 ]; then
    .venv/bin/python -m oraculum.cli web
else
    .venv/bin/python -m oraculum.cli "$@"
fi
