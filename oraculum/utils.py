from __future__ import annotations

import platform
import re
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any, NamedTuple


class CommandResult(NamedTuple):
    """Resultado de ejecutar un comando del sistema operativo.

    Encapsula el codigo de retorno, stdout y stderr de forma inmutable.
    Utilizado como tipo de retorno uniforme en todas las funciones que
    invocan subprocesos (local y remoto).
    """

    returncode: int
    stdout: str
    stderr: str


def is_windows() -> bool:
    """Determina si el sistema operativo actual es Windows.

    Returns:
        True si la plataforma es Windows, False en caso contrario.
    """
    return platform.system() == "Windows"


def is_linux() -> bool:
    """Determina si el sistema operativo actual es Linux.

    Returns:
        True si la plataforma es Linux, False en caso contrario.
    """
    return platform.system() == "Linux"


def run_command(command: list[str], timeout: int = 10) -> CommandResult:
    """Ejecuta un comando del sistema con timeout y manejo de errores.

    Verifica que el binario exista via shutil.which antes de ejecutar.
    Captura TimeoutExpired y OSError devolviendo CommandResult con
    codigos de error estandar (124 para timeout, 127 para no encontrado).

    Args:
        command: Lista de argumentos del comando (ej. ['systemctl', 'status']).
        timeout: Segundos maximos de espera. Por defecto 10.

    Returns:
        CommandResult con returncode, stdout y stderr del comando.
    """
    if not command:
        return CommandResult(returncode=127, stdout="", stderr="Empty command")
    if shutil.which(command[0]) is None:
        return CommandResult(returncode=127, stdout="", stderr=f"Command not found: {command[0]}")

    try:
        proc = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return CommandResult(proc.returncode, proc.stdout.strip(), proc.stderr.strip())
    except subprocess.TimeoutExpired:
        return CommandResult(returncode=124, stdout="", stderr=f"Command timed out: {' '.join(command)}")
    except OSError as exc:
        return CommandResult(returncode=1, stdout="", stderr=str(exc))


def safe_read_text(path: str | Path) -> str | None:
    """Lee un archivo de texto de forma segura, devolviendo None en caso de error.

    Usa encoding UTF-8 con errors='ignore' para tolerar caracteres no UTF-8.
    Captura FileNotFoundError, PermissionError y OSError sin lanzar excepciones.

    Args:
        path: Ruta al archivo a leer (str o Path).

    Returns:
        Contenido del archivo como string, o None si no se pudo leer.
    """
    try:
        return Path(path).read_text(encoding="utf-8", errors="ignore")
    except (FileNotFoundError, PermissionError, OSError):
        return None


def parse_ssh_directives(text: str) -> dict[str, str]:
    """Parsea directivas de configuracion estilo sshd_config.

    Procesa lineas ignorando comentarios (#) y lineas vacias. Cada linea
    con formato 'clave valor' se almacena con clave en minusculas. Los
    comentarios inline (tras #) se eliminan.

    Args:
        text: Contenido completo del archivo de configuracion SSH.

    Returns:
        Diccionario con pares clave (minuscula) -> valor.
    """
    directives: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "#" in line:
            line = line.split("#", 1)[0].strip()
        parts = line.split()
        if len(parts) >= 2:
            key = parts[0].lower()
            value = " ".join(parts[1:]).strip()
            directives[key] = value
    return directives


def hostname() -> str:
    """Obtiene el nombre de host de la maquina local.

    Returns:
        Nombre de host reportado por socket.gethostname().
    """
    return socket.gethostname()


def detect_platform() -> str:
    """Detecta la plataforma y version del sistema operativo.

    En Linux delega en detect_linux_distro para obtener nombre amigable
    (Ubuntu 22.04, Debian 12, etc.). En Windows y macOS usa las APIs
    nativas de version.

    Returns:
        Cadena descriptiva de la plataforma (ej. 'Ubuntu 22.04.3 LTS').
    """
    system = platform.system()
    if system == "Linux":
        return detect_linux_distro()
    if system == "Windows":
        return detect_windows_version()
    if system == "Darwin":
        return detect_macos_version()
    return f"{system} {platform.release()}"


def detect_linux_distro() -> str:
    """Lee /etc/os-release para obtener el nombre amigable de la distribucion.

    Extrae PRETTY_NAME o NAME del archivo os-release. Si no existe,
    devuelve platform.platform() como fallback.

    Returns:
        Nombre de la distribucion Linux (ej. 'Ubuntu 22.04.3 LTS').
    """
    os_release = safe_read_text("/etc/os-release")
    if not os_release:
        return platform.platform()

    values: dict[str, str] = {}
    for line in os_release.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key] = value.strip().strip('"')
    pretty = values.get("PRETTY_NAME")
    if pretty:
        return pretty
    return values.get("NAME", "Linux")


def detect_windows_version() -> str:
    """Obtiene la version de Windows usando la API de platform.

    Returns:
        Cadena descriptiva (ej. 'Windows 10 (10.0.19045)').
    """
    try:
        return f"Windows {platform.win32_ver()[0]} ({platform.release()})"
    except Exception:
        return f"Windows {platform.release()}"


def detect_macos_version() -> str:
    """Obtiene la version de macOS ejecutando sw_vers -productVersion.

    Returns:
        Cadena descriptiva (ej. 'macOS 14.3.1').
    """
    try:
        proc = subprocess.run(["sw_vers", "-productVersion"], capture_output=True, text=True, timeout=5)
        if proc.returncode == 0:
            return f"macOS {proc.stdout.strip()}"
    except Exception:
        pass
    return f"macOS {platform.release()}"


def platform_id() -> str:
    """Devuelve un identificador normalizado de la plataforma.

    En Windows devuelve 'windows'. En Linux devuelve los IDs de distro
    (debian, ubuntu, etc.) separados por coma. En otros SO devuelve el
    nombre del sistema en minusculas.

    Returns:
        Identificador de plataforma normalizado.
    """
    if is_windows():
        return "windows"
    if is_linux():
        detect_result = distro_id_like()
        if detect_result:
            return ",".join(sorted(detect_result))
        return "linux"
    return platform.system().lower()


def distro_id_like() -> set[str]:
    """Extrae los identificadores ID e ID_LIKE de /etc/os-release.

    Util para determinar que gestor de paquetes usar (apt, dnf, etc.)
    y que familia de distribucion esta presente.

    Returns:
        Conjunto de identificadores de distribucion en minusculas.
        Vacio si no es Linux o no existe /etc/os-release.
    """
    if not is_linux():
        return set()
    os_release = safe_read_text("/etc/os-release")
    if not os_release:
        return set()
    values: dict[str, str] = {}
    for line in os_release.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key] = value.strip().strip('"').lower()

    result = set()
    for key in ("ID", "ID_LIKE"):
        if key in values:
            result.update(values[key].split())
    return result



def arp_scan(subnet: str) -> list[dict[str, str]]:
    """Escanea hosts en una subred usando la tabla ARP del sistema.

    Ejecuta 'arp -a' y parsea la salida. Si arp no esta disponible o no
    produce resultados, usa _socket_scan_subnet como fallback.

    Args:
        subnet: Subred en formato CIDR (ej. '192.168.1.0/24').

    Returns:
        Lista de diccionarios con 'ip' y 'mac' de cada host.
    """
    hosts: list[dict[str, str]] = []

    if shutil.which("arp"):
        try:
            proc = subprocess.run(
                ["arp", "-a"], capture_output=True, text=True, timeout=15
            )
            if proc.returncode == 0:
                hosts = _parse_arp_output(proc.stdout, subnet)
        except (subprocess.TimeoutExpired, OSError):
            pass

    if not hosts:
        hosts = _socket_scan_subnet(subnet)

    return hosts


def _parse_arp_output(output: str, subnet: str) -> list[dict[str, str]]:
    """Parsea la salida de 'arp -a' para extraer pares IP-MAC.

    Soporta formatos de Windows, Linux y macOS mediante multiples patrones
    regex. Filtra direcciones broadcast, multicast, loopback y APIPA.
    Descarta entradas con MAC broadcast (FF:FF:FF:FF:FF:FF).

    Args:
        output: Salida completa del comando arp -a.
        subnet: Subred de referencia (no usada en el filtrado actual).

    Returns:
        Lista de diccionarios con 'ip' y 'mac' de hosts validos.
    """
    hosts: list[dict[str, str]] = []
    clean_subnet = subnet.split("/")[0]
    base_octets = clean_subnet.split(".")
    if len(base_octets) != 4:
        return hosts

    lines = output.strip().splitlines()

    for line in lines:
        line = line.strip()
        if not line:
            continue

        ip = None
        mac = None

        if is_windows():
            m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([\da-fA-F]{2}(?:-[\da-fA-F]{2}){5})\s+", line)
            if m:
                ip = m.group(1)
                mac = m.group(2)
        else:
            m = re.match(r"\S+\s+\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([\da-fA-F:]+)", line)
            if not m:
                m = re.match(r"\?\s+\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([\da-fA-F:]+)", line)
            if not m:
                m = re.match(r"(\d+\.\d+\.\d+\.\d+)\s+ether\s+([\da-fA-F:]+)", line)
            if not m:
                m = re.match(r"(\d+\.\d+\.\d+\.\d+)\s+([\da-fA-F:]{17})", line)
            if m:
                ip = m.group(1)
                mac = m.group(2)

        if ip and mac:
            if ip == "255.255.255.255" or ip.startswith("224.") or ip.startswith("239."):
                continue
            if mac.upper() in ("FF-FF-FF-FF-FF-FF", "FF:FF:FF:FF:FF:FF"):
                continue
            if ip.startswith("127.") or ip.startswith("169.254."):
                continue
            hosts.append({"ip": ip, "mac": mac})

    return hosts


def _socket_scan_subnet(subnet: str, timeout: float = 0.5) -> list[dict[str, str]]:
    """Escanea una subred /24 via conexiones TCP a un puerto de sondeo.

    En Windows sondea el puerto 445 (SMB), en Linux el puerto 22 (SSH).
    Es mas lento que ARP pero funciona cuando la tabla ARP no esta disponible.

    Args:
        subnet: Subred /24 (ej. '192.168.1.0/24').
        timeout: Timeout por conexion en segundos. Por defecto 0.5.

    Returns:
        Lista de diccionarios con 'ip' y 'mac' (MAC vacia en este modo).
    """
    hosts: list[dict[str, str]] = []
    base = ".".join(subnet.split(".")[:3])
    probe_port = 445 if is_windows() else 22

    for i in range(1, 255):
        ip = f"{base}.{i}"
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, probe_port))
            sock.close()
            if result == 0:
                hosts.append({"ip": ip, "mac": ""})
        except OSError:
            pass

    return hosts


def ping_host(ip: str, timeout: int = 2) -> bool:
    """Verifica si un host responde a ping ICMP.

    Adapta los parametros de ping segun el SO: -n en Windows, -c en Linux.
    Usa 1 solo paquete para ser rapido y no intrusivo.

    Args:
        ip: Direccion IP del host a comprobar.
        timeout: Timeout en segundos. Por defecto 2.

    Returns:
        True si el host respondio al ping, False en caso contrario.
    """
    param = "-n" if is_windows() else "-c"
    timeout_param = "-w" if is_windows() else "-W"

    try:
        cmd = ["ping", param, "1", timeout_param, str(timeout * 1000 if is_windows() else timeout), ip]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 3)
        return proc.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def ssh_execute(
    host: str, username: str, password: str, command: str, timeout: int = 30
) -> CommandResult:
    """Ejecuta un comando via SSH en un host remoto usando paramiko.

    Implementa TOFU (Trust On First Use): la primera conexion acepta y guarda
    la clave del host; conexiones posteriores verifican que no cambio. Usa
    .oraculum-inventory/known_hosts como almacen de claves locales. Filtra
    mensajes de error de paramiko para producir mensajes amigables en espanol.

    Args:
        host: IP o hostname del equipo remoto.
        username: Usuario para autenticacion SSH.
        password: Contrasena para autenticacion SSH.
        command: Comando a ejecutar en el host remoto.
        timeout: Timeout en segundos. Por defecto 30.

    Returns:
        CommandResult con returncode, stdout y stderr de la ejecucion remota.
    """
    try:
        import paramiko
    except ImportError:
        return CommandResult(returncode=1, stdout="", stderr="paramiko is not installed. Run: pip install paramiko")

    import logging
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)

    # Usamos el archivo known_hosts del proyecto en lugar de AutoAddPolicy.
    # Esto implementa TOFU (Trust On First Use) para SSH: la primera conexion
    # acepta la clave y la guarda; conexiones posteriores verifican que no cambio.
    known_hosts_path = Path(".oraculum-inventory/known_hosts")
    known_hosts_path.parent.mkdir(parents=True, exist_ok=True)
    if not known_hosts_path.exists():
        known_hosts_path.write_text("", encoding="utf-8")

    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.load_host_keys(str(known_hosts_path))
    client.set_missing_host_key_policy(paramiko.WarningPolicy())

    try:
        client.connect(
            hostname=host,
            username=username,
            password=password,
            timeout=timeout,
            allow_agent=False,
            look_for_keys=False,
            banner_timeout=20,
            auth_timeout=timeout,
            disabled_algorithms={"pubkeys": []},
        )

        # Verificacion TOFU post-conexion: si el host no esta en known_hosts,
        # guardamos su clave automaticamente (primera vez).
        _ensure_host_key_saved(client, host, known_hosts_path)

        _stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        returncode = stdout.channel.recv_exit_status()
        return CommandResult(
            returncode=returncode,
            stdout=stdout.read().decode("utf-8", errors="replace").strip(),
            stderr=stderr.read().decode("utf-8", errors="replace").strip(),
        )
    except Exception as exc:
        msg = str(exc)
        if "Error reading SSH protocol banner" in msg or "EOFError" in msg or "EOF" in str(type(exc).__name__):
            return CommandResult(returncode=1, stdout="", stderr=f"SSH: {host}:22 no parece ser un servidor SSH (conexion cerrada sin banner). Verifica el puerto y el servicio.")
        if "Authentication failed" in msg or "authentication" in msg.lower():
            return CommandResult(returncode=1, stdout="", stderr=f"SSH: autenticacion fallida para '{username}' en {host}. Verifica credenciales.")
        if "Connection refused" in msg or "No connection could be made" in msg:
            return CommandResult(returncode=1, stdout="", stderr=f"SSH: conexion rechazada en {host}:22. Verifica que SSH este corriendo y el puerto 22 este abierto.")
        if "timeout" in msg.lower() or "timed out" in msg.lower():
            return CommandResult(returncode=1, stdout="", stderr=f"SSH: timeout conectando a {host}:22. Verifica conectividad de red y firewall.")
        if "not a valid RSA" in msg or "key exchange" in msg.lower():
            return CommandResult(returncode=1, stdout="", stderr=f"SSH: error de negociacion con {host}: {msg}")
        return CommandResult(returncode=1, stdout="", stderr=f"SSH error en {host}: {msg}")
    finally:
        client.close()


def _ensure_host_key_saved(client: Any, host: str, known_hosts_path: Path) -> None:
    """Guarda la clave del host en known_hosts si es la primera conexion (TOFU)."""
    try:
        transport = client.get_transport()
        if transport is None:
            return
        remote_key = transport.get_remote_server_key()
        if remote_key is None:
            return
        key_type = remote_key.get_name()
        key_data = remote_key.get_base64()

        host_keys = client.get_host_keys()
        try:
            existing = host_keys.lookup(host)
        except Exception:
            existing = None

        if existing is None or len(existing) == 0:
            # Primera vez: guardamos la clave (TOFU)
            with open(str(known_hosts_path), "a", encoding="utf-8") as fh:
                fh.write(f"{host} {key_type} {key_data}\n")
    except Exception:
        # Si falla la verificacion/guardado de clave, no interrumpimos el flujo.
        # La conexion ya esta establecida.
        pass


def winrm_execute(
    host: str, username: str, password: str, command: str, timeout: int = 30
) -> CommandResult:
    """Ejecuta un comando via WinRM en un host Windows remoto.

    Intenta HTTPS (puerto 5986) primero para proteger las credenciales en
    transito. Si falla, usa HTTP (puerto 5985) con un warning de seguridad.
    La validacion de certificados se desactiva porque en entornos LAN los
    servidores WinRM raramente tienen certificados de CA de confianza.

    Args:
        host: IP o hostname del equipo Windows remoto.
        username: Usuario para autenticacion WinRM.
        password: Contrasena para autenticacion WinRM.
        command: Comando a ejecutar en el host remoto.
        timeout: Timeout en segundos. Por defecto 30.

    Returns:
        CommandResult con returncode, stdout y stderr de la ejecucion remota.
    """
    try:
        import winrm
    except ImportError:
        return CommandResult(returncode=1, stdout="", stderr="pywinrm is not installed. Run: pip install pywinrm")

    import logging

    # Intentamos HTTPS primero (SEC-02: mitigar exposicion de credenciales)
    session = None
    try:
        session = winrm.Session(
            f"https://{host}:5986/wsman",
            auth=(username, password),
            transport="ntlm",
            server_cert_validation="ignore",
        )
        response = session.run_cmd("ver")
        if response.status_code != 0:
            session = None
    except Exception:
        session = None

    if session is None:
        logging.getLogger("oraculum").warning(
            "WinRM HTTPS fallo para %s:5986. Usando HTTP (texto plano). "
            "Se recomienda configurar HTTPS en el host remoto.",
            host,
        )
        session = winrm.Session(
            f"http://{host}:5985/wsman",
            auth=(username, password),
            transport="ntlm",
        )

    try:
        encoded_cmd = f"cmd /c {command}"
        response = session.run_cmd(encoded_cmd)
        return CommandResult(
            returncode=response.status_code,
            stdout=response.std_out.decode("utf-8", errors="replace").strip(),
            stderr=response.std_err.decode("utf-8", errors="replace").strip(),
        )
    except Exception as exc:
        msg = str(exc)
        if "401" in msg or "Unauthorized" in msg:
            return CommandResult(returncode=1, stdout="", stderr=f"WinRM: acceso denegado (401). Verifica usuario '{username}' y contrasena para {host}")
        if "Errno 10061" in msg or "Connection refused" in msg or "No connection could be made" in msg:
            return CommandResult(returncode=1, stdout="", stderr=f"WinRM: conexion rechazada en {host}:5985. Verifica que WinRM este habilitado (winrm quickconfig) y el puerto 5985 este abierto.")
        if "timeout" in msg.lower() or "timed out" in msg.lower():
            return CommandResult(returncode=1, stdout="", stderr=f"WinRM: timeout conectando a {host}:5985. Verifica conectividad de red y firewall.")
        return CommandResult(returncode=1, stdout="", stderr=f"WinRM error en {host}: {msg}")


def platform_detect_remote(host: str, username: str, password: str, timeout: int = 15) -> tuple[str, str]:
    """Detecta la plataforma de un host remoto probando SSH y WinRM.

    Intenta SSH primero (uname -s) y si falla intenta WinRM (ver). Si
    ninguno funciona, devuelve ('Unknown', mensaje_error).

    Args:
        host: IP o hostname del equipo remoto.
        username: Usuario para autenticacion.
        password: Contrasena para autenticacion.
        timeout: Timeout en segundos. Por defecto 15.

    Returns:
        Tupla (plataforma, mensaje_error). La plataforma es 'Windows',
        'Linux' o 'Unknown'.
    """
    result = ssh_execute(host, username, password, "uname -s 2>/dev/null || ver 2>/dev/null || cat /etc/os-release 2>/dev/null", timeout=timeout)
    if result.returncode == 0:
        stdout_lower = result.stdout.lower()
        if "windows" in stdout_lower or "microsoft" in stdout_lower:
            return "Windows", ""
        if "linux" in stdout_lower:
            return "Linux", ""

    ssh_error = result.stderr if result.returncode != 0 else ""

    result = winrm_execute(host, username, password, "ver", timeout=timeout)
    if result.returncode == 0:
        return "Windows", ""

    winrm_error = result.stderr if result.returncode != 0 else ""

    combined = ""
    if ssh_error:
        combined += f"SSH: {ssh_error}"
    if winrm_error:
        if combined:
            combined += " | "
        combined += f"WinRM: {winrm_error}"

    return "Unknown", combined
