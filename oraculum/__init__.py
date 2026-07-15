"""ORACULUM: auditor de postura de seguridad remoto con panel web y sistema de puntuacion.

Paquete principal de ORACULUM v2.0.0. Expone la version del proyecto y sirve como
punto de entrada para la importacion de modulos internos.

Modulos principales:
- cli: interfaz de linea de comandos con typer
- webapp: servidor web con dashboard interactivo
- engine: motor de escaneo local y remoto
- models: modelos de datos (dataclasses)
- scoring: sistema de puntuacion con limites por severidad
- profiles: perfiles de escaneo con multiplicadores de categoria
- crypto: cifrado Fernet con derivacion PBKDF2
- history: persistencia de instantaneas de auditoria
- network: escaneo de red y deteccion de subredes
- compare: comparacion de informes
- utils: utilidades de sistema, red y ejecucion de comandos
- checks/: modulos de verificacion de seguridad
- exporters/: formatos de exportacion (JSON, HTML, Markdown, PDF, SARIF)
- remoting/: ejecutores remotos SSH/WinRM e inventario de maquinas
"""

__all__ = ["__version__"]
__version__ = "2.0.0"