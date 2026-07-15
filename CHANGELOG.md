# Changelog

Todas las modificaciones notables de este proyecto se documentan en este archivo.

El formato esta basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.0.0/),
y este proyecto adhiere a [Semantic Versioning](https://semver.org/lang/es/).

## [2.0.0] - 2026-07-08

### Añadido
- Interfaz web completa con panel de control interactivo para auditoria local y remota.
- Soporte para escaneo remoto a traves de SSH (paramiko) y WinRM (pywinrm).
- Inventario persistente de maquinas con almacenamiento de credenciales cifrado (Fernet + PBKDF2).
- Escaneo automatico de red local (ARP + ICMP fallback) con deteccion de subredes adicionales.
- Exportacion de informes a formatos JSON, HTML, Markdown, PDF (reportlab) y SARIF.
- Sistema de perfiles de escaneo: workstation, server, minimal.
- Sistema de puntuacion con limites por severidad y multiplicadores de categoria.
- Historial de instantaneas con comparacion de tendencia y delta.
- Autenticacion de acceso a la interfaz web mediante token con cookie HttpOnly.
- Cabeceras de seguridad HTTP: CSP con nonce, X-Content-Type-Options, X-Frame-Options.
- Mecanismo TOFU (Trust On First Use) para claves SSH remotas.
- Desglose detallado de puntuacion por severidad con limites configurables.
- Diez modulos de verificacion de seguridad: system, ssh, firewall, ports, enabled_services, services, users, permissions, updates, auth.
- Scripts de arranque multiplataforma (oraculum.bat para Windows, oraculum.sh para Linux/macOS).
- Suite de tests unitarios con pytest y cobertura de modelos, scoring, profiles, crypto y utilities.
- Documentacion tecnica completa en docs/architecture.md.

### Modificado
- Refactorizacion del modulo de cifrado para separar responsabilidades de derivacion de clave y cifrado Fernet.
- Mejora del manejo de autenticacion en la webapp con comparacion de tokens via secrets.compare_digest.
- Refactorizacion de los ejecutores remotos con fabrica get_executor() y soporte TOFU automatico.
- Los exportadores pasan a usar OrderedDict en SARIF para garantizar orden deterministico de reglas.

### Seguridad
- Cifrado de credenciales remotas en disco con Fernet derivado de passphrase via PBKDF2-HMAC-SHA256 (600000 iteraciones).
- CSP con nonce unico por peticion y 'strict-dynamic' para prevencion de XSS.
- Cookie HttpOnly SameSite=Lax para el token de autenticacion.
- Autenticacion de acceso a la webapp obligatoria (token de 48 bytes aleatorio).
- TOFU para SSH con verificacion manual de claves tras la conexion.
- Permisos 0o600 en el archivo .keyfile para proteger las claves de cifrado.

## [1.0.0] - 2026-06-01

### Añadido
- Version inicial de ORACULUM como auditor de seguridad local por linea de comandos.
- Motor de verificacion con diez modulos de chequeo.
- Exportacion de informes JSON y Markdown.
- Perfiles de escaneo basicos (workstation, server, minimal).
- Sistema de puntuacion lineal con limites por severidad.

