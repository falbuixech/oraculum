# Arquitectura de ORACULUM v2.0.0

## Vision general

ORACULUM es un auditor de postura de seguridad con arquitectura modular que opera en tres modos:

1. **Modo local**: ejecuta verificaciones directamente en el sistema operativo anfitrion mediante comandos del sistema.
2. **Modo remoto**: se conecta a equipos remotos via SSH (Linux) o WinRM (Windows) y ejecuta verificaciones delegadas.
3. **Modo web**: expone un panel interactivo a traves de un servidor HTTP local que unifica escaneo local, remoto y gestion de inventario.

## Principios arquitectonicos

- **Simplicidad**: uso exclusivo de la biblioteca estandar de Python para el servidor web (http.server), evitando dependencias externas de servidores.
- **Autocontencion**: la herramienta funciona con solo clonar e instalar dependencias Python; no requiere Docker, bases de datos externas ni servicios adicionales.
- **Modularidad**: cada subsistema esta aislado en su propio modulo con responsabilidades claramente definidas.
- **Seguridad por defecto**: cifrado de credenciales, TOFU para SSH, autenticacion obligatoria en la webapp, cabeceras CSP.
- **Multiplataforma**: soporte para Linux y Windows tanto como objetivo de escaneo como plataforma de ejecucion.

## Diagrama de modulos

```
oraculum/
|-- cli.py          # Punto de entrada CLI (typer)
|-- webapp.py       # Servidor web + dashboard HTML/CSS/JS
|-- engine.py       # Motor de escaneo local y remoto
|-- models.py       # Modelos de datos (dataclasses)
|-- scoring.py      # Sistema de puntuacion con limites por severidad
|-- profiles.py     # Perfiles de escaneo con multiplicadores
|-- crypto.py       # Cifrado Fernet + derivacion PBKDF2
|-- compare.py      # Comparacion de informes
|-- history.py      # Persistencia de instantaneas
|-- network.py      # Escaneo de red y deteccion de subredes
|-- utils.py        # Utilidades de sistema, red y comandos
|
|-- checks/         # Modulos de verificacion de seguridad
|   |-- system.py          # Informacion del sistema y version del kernel
|   |-- ssh.py             # Configuracion SSH (PermitRootLogin, PasswordAuth)
|   |-- firewall.py        # Estado de firewall (ufw, nftables, iptables)
|   |-- ports.py           # Puertos TCP en escucha
|   |-- services.py        # Servicios en escucha con puertos sensibles
|   |-- enabled_services.py # Servicios systemd habilitados al arranque
|   |-- users.py           # Cuentas de usuario, UID 0, grupos privilegiados
|   |-- permissions.py     # Archivos world-writable y binarios SUID/SGID
|   |-- updates.py         # Paquetes actualizables (apt)
|   `-- auth.py            # PAM faillock, pwquality, fail2ban
|
|-- exporters/      # Formatos de exportacion de informes
|   |-- json_exporter.py   # JSON
|   |-- html_exporter.py   # HTML autoconenido
|   |-- markdown_exporter.py # Markdown
|   |-- pdf_exporter.py    # PDF via reportlab
|   `-- sarif_exporter.py  # SARIF 2.1.0
|
`-- remoting/       # Infraestructura de escaneo remoto
    |-- executor.py        # Ejecutores SSH y WinRM con TOFU
    `-- inventory.py       # Inventario de maquinas y credenciales
```

## Flujo de ejecucion

### Escaneo local (CLI)

```
Usuario -> cli.py:scan() -> engine.run_scan()
  -> resolve_checks() selecciona checks segun perfil y filtros
  -> Para cada check: CHECK_REGISTRY[check]() -> list[Finding]
  -> apply_profile() ajusta puntos segun multiplicadores de categoria
  -> compute_score_breakdown() calcula puntuacion con limites
  -> _render_terminal() muestra tabla o exporta segun flags
```

### Escaneo remoto (CLI y web)

```
Webapp/Cli -> engine.run_remote_scan()
  -> resolve_checks() selecciona checks segun perfil
  -> Para cada check con implementacion remota en REMOTE_CHECK_REGISTRY:
     check_fn(executor, platform) -> list[Finding]
  -> Checks sin implementacion remota reciben Finding 'unsupported'
  -> apply_profile() + compute_score_breakdown()
```

### Panel web

```
Navegador -> ThreadingHTTPServer (127.0.0.1:8765)
  -> OraculumHandler.do_GET() / do_POST()
  -> Autenticacion: token via cookie HttpOnly o query param
  -> Rutas:
     GET  /                -> render_home() (panel principal)
     POST /scan/local      -> run_scan() local
     POST /scan/machine    -> run_remote_scan() via get_executor()
     POST /network/scan    -> net_scan_subnet() (ARP + ICMP)
     POST /machine/add     -> _inventory.add_machine()
     POST /machine/remove  -> _inventory.remove_machine()
     POST /machine/edit    -> _inventory.update_machine()
     POST /credentials/set -> _credstore.add_credentials()
     POST /api/shutdown    -> sys.exit(0)
```

## Modelo de datos

### Entidades principales

- **ScanReport**: resultado completo de un escaneo (metadatos, hallazgos, puntuacion).
- **ScanMetadata**: informacion del host y entorno de ejecucion.
- **Finding**: hallazgo individual con severidad, estado, evidencia y remediacion.
- **ScoringBreakdown**: desglose de puntuacion con deducciones por severidad y limites.
- **Machine**: maquina del inventario (ID, hostname, IP, plataforma, estado, ultima puntuacion).
- **ProfileSpec**: especificacion de perfil de escaneo (checks, multiplicadores).
- **ComparisonResult**: resultado de comparacion entre dos informes.
- **Snapshot**: entrada en el historial de instantaneas.

### Flujo de puntuacion

```
BASE_SCORE = 100
Para cada Finding con status fail o warn y points > 0:
  deduccion[severidad] += finding.points

Para cada severidad:
  deduccion_limitada[severidad] = min(deduccion[severidad], SEVERITY_CAPS[severidad])

total_deduccion = sum(deduccion_limitada)
puntuacion_final = max(0, min(100, 100 - total_deduccion))
calificacion = funcion de puntuacion_final:
  >= 90: Excelente
  >= 75: Bueno
  >= 60: Aceptable
  >= 40: Debil
  >= 20: Deficiente
  < 20:  Critico
```

### Limites por severidad

| Severidad | Limite de deduccion |
|-----------|---------------------|
| critical  | 80                  |
| high      | 30                  |
| medium    | 18                  |
| low       | 8                   |
| info      | 0                   |

## Sistema de perfiles

Tres perfiles predefinidos que modifican los checks incluidos y los multiplicadores de puntuacion:

- **workstation**: perfil equilibrado para equipos de usuario. Multiplicadores neutros con reduccion ligera en network (0.9).
- **server**: perfil estricto para servidores. Multiplicadores aumentados en network (1.25), firewall (1.25), authentication (1.2), identity (1.15), patching (1.1).
- **minimal**: perfil minimo con solo verificaciones criticas. Solo incluye ssh, firewall, users, auth.

## Cifrado de credenciales

Las credenciales de equipos remotos se almacenan cifradas en disco usando:

1. **Derivacion de clave**: PBKDF2-HMAC-SHA256 con 600000 iteraciones y salt aleatorio de 16 bytes.
2. **Cifrado**: Fernet (AES-128-CBC + HMAC-SHA256) sobre la clave interna.
3. **Doble capa**: la passphrase del usuario deriva una clave que cifra la clave Fernet interna. La clave interna cifra las credenciales.
4. **Proteccion de archivo**: `.keyfile` con permisos 0o600 (solo lectura/escritura para el propietario).

## Seguridad del panel web

- **Autenticacion**: token aleatorio de 48 bytes generado al iniciar el servidor.
- **Cookie**: HttpOnly, SameSite=Lax, Path=/, Max-Age=86400.
- **CSP**: `script-src 'nonce-{nonce}' 'strict-dynamic'` con nonce unico por peticion.
- **Cabeceras**: X-Content-Type-Options: nosniff, X-Frame-Options: DENY.
- **Comparacion de tokens**: `secrets.compare_digest()` para mitigar timing attacks.
- **Loopback-only**: el servidor se vincula exclusivamente a 127.0.0.1.

## TOFU (Trust On First Use) para SSH

1. Se carga el archivo `known_hosts` del proyecto (`.oraculum-inventory/known_hosts`).
2. En la primera conexion a un host, se lanza `HostKeyUnknownError`.
3. Si `auto_accept_host_key=True` (webapp), se acepta automaticamente la clave y se guarda.
4. En conexiones posteriores, si la clave cambio, se lanza `HostKeyMismatchError` (posible MITM).

## Dependencias

### Nucleo (obligatorias)
- **typer** (>=0.12, <1.0): CLI interactiva con autocompletado.
- **rich** (>=13.7, <14.0): formateo de tablas y salida enriquecida en terminal.
- **cryptography** (transitiva via paramiko): usada directamente para Fernet en el modulo crypto.

### Opcionales
- **reportlab** (>=4.3, <5.0): generacion de informes PDF.
- **paramiko** (>=3.0, <4.0): conexion SSH remota.
- **pywinrm** (>=0.5, <1.0): conexion WinRM a hosts Windows.

### Desarrollo
- **pytest** (>=8.0, <9.0): framework de testing.
- **pytest-cov** (>=5.0, <6.0): cobertura de tests.
- **mypy** (>=1.10, <2.0): verificacion de tipos estatica.
- **ruff** (>=0.6, <1.0): linter y formateador.

## Autor

falbuixech
