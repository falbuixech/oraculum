# ORACULUM

Auditor de postura de seguridad remoto con panel web interactivo, informes profesionales y sistema de puntuacion.

## Descripcion

ORACULUM es una herramienta de auditoria de seguridad para sistemas operativos Linux y Windows. Ejecuta verificaciones locales de solo lectura sin realizar explotacion activa, generando informes detallados con puntuacion de riesgo, hallazgos clasificados por severidad y guias de remediacion especificas. Soporta escaneo remoto via SSH y WinRM, descubrimiento automatico de equipos en la red local y exportacion a multiples formatos.

## Caracteristicas

- **Diez modulos de verificacion**: system, ssh, firewall, ports, enabled_services, services, users, permissions, updates, auth.
- **Panel web interactivo**: dashboard con filtros, ordenacion, busqueda y visualizacion de puntuacion.
- **Escaneo remoto**: SSH (paramiko) y WinRM (pywinrm) con TOFU automatico.
- **Descubrimiento de red**: escaneo ARP + ICMP de la subred local con deteccion automatica de subredes adicionales.
- **Inventario persistente**: gestion de maquinas con credenciales cifradas (Fernet + PBKDF2).
- **Exportacion profesional**: JSON, HTML, Markdown, PDF (via reportlab) y SARIF 2.1.0.
- **Sistema de puntuacion**: puntuacion 0-100 con limites por severidad y multiplicadores de categoria segun perfil.
- **Historial y tendencia**: guardado de instantaneas con comparacion de puntuacion y delta.
- **Perfiles de escaneo**: workstation, server y minimal.
- **Seguridad por defecto**: autenticacion de la webapp con token, CSP con nonce, cookies HttpOnly, cifrado de credenciales.

## Requisitos

- Python 3.11 o superior
- Dependencias base: typer, rich (instaladas automaticamente)
- Dependencias opcionales:
  - pdf: reportlab para exportacion PDF
  - remote: paramiko, pywinrm para escaneo remoto

## Instalacion

### Desde PyPI (recomendado)

```bash
pip install oraculum[remote]
```

### Desde codigo fuente

```bash
git clone <repositorio>
cd oraculum
pip install -e ".[remote]"
```

### Uso portable (sin instalacion)

El proyecto incluye scripts de arranque multiplataforma que crean automaticamente un entorno virtual y gestionan las dependencias:

```bash
# Windows
oraculum.bat

# Linux / macOS
./oraculum.sh
```

## Uso

### Escaneo local por CLI

```bash
# Escaneo completo con perfil workstation
oraculum scan

# Escaneo con perfil server, exportando a PDF
oraculum scan --profile server --pdf --output informe.pdf

# Escaneo solo de verificaciones especificas
oraculum scan --checks ssh,firewall,users --json --output resultado.json

# Escaneo con historial
oraculum scan --save-history --label "auditoria-trimestral"
```

### Panel web

```bash
oraculum web
```

Abre el navegador en `http://127.0.0.1:8765` y usa el token de acceso que aparece en la consola.

### Comparacion de informes

```bash
# Comparar dos informes JSON
oraculum compare informe_anterior.json informe_actual.json

# Comparar con salida JSON
oraculum compare antes.json despues.json --json
```

### Gestion de historial

```bash
# Guardar instantanea
oraculum history save --profile server --label "pre-parcheo"

# Listar instantaneas
oraculum history list --limit 10

# Ver tendencia de puntuacion
oraculum history trend

# Comparar las dos ultimas instantaneas
oraculum history compare-latest

# Exportar instantanea especifica
oraculum history show <snapshot_id> --pdf --output historico.pdf
```

### Escaneo de red

El panel web incluye un boton de escaneo de red que descubre maquinas activas en la subred local usando ARP e ICMP. Las maquinas descubiertas se añaden al inventario automaticamente. Tambien se pueden añadir maquinas manualmente proporcionando IP, usuario y contraseña.

## Arquitectura

La documentacion tecnica detallada se encuentra en [docs/architecture.md](docs/architecture.md).

Estructura de modulos:

- `oraculum/checks/`: modulos de verificacion de seguridad (system, ssh, firewall, ports, services, users, permissions, updates, auth, enabled_services).
- `oraculum/exporters/`: formatos de exportacion (JSON, HTML, Markdown, PDF, SARIF).
- `oraculum/remoting/`: ejecutores remotos SSH y WinRM, inventario de maquinas, almacen de credenciales.
- `oraculum/engine.py`: motor de escaneo local y remoto con registro de checks.
- `oraculum/scoring.py`: sistema de puntuacion con limites por severidad.
- `oraculum/profiles.py`: perfiles de escaneo con multiplicadores.
- `oraculum/cli.py`: interfaz de linea de comandos (typer).
- `oraculum/webapp.py`: servidor web (http.server stdlib) con dashboard interactivo.
- `oraculum/crypto.py`: cifrado de credenciales (PBKDF2 + Fernet).
- `oraculum/history.py`: persistencia de instantaneas de auditoria.
- `oraculum/network.py`: escaneo de red y deteccion de subredes.
- `oraculum/models.py`: modelos de datos (dataclasses).
- `oraculum/compare.py`: comparacion de informes.
- `oraculum/utils.py`: utilidades de sistema, red y ejecucion de comandos.

## Desarrollo

### Entorno

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows
.venv\Scripts\activate

pip install -e ".[dev,remote,pdf]"
```

### Tests

```bash
pytest
pytest --cov=oraculum tests/
```

### Linting y tipos

```bash
ruff check oraculum/
mypy oraculum/
```

## Licencia

MIT. Vea el archivo [LICENSE](LICENSE) para mas detalles.

## Autor

falbuixech
