from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from oraculum.utils import CommandResult, platform_detect_remote


class HostKeyUnknownError(Exception):
    """El host no esta en known_hosts. El caller debe decidir si aceptar (TOFU).

    Se lanza durante la conexion SSH cuando la clave del host remoto no esta
    registrada en known_hosts. El caller puede capturarla y llamar a
    accept_host_key() para implementar Trust On First Use, o rechazar la
    conexion por seguridad.

    Args:
        host: IP o hostname del equipo remoto.
        key: Clave publica del host en formato 'tipo base64'.
    """

    def __init__(self, host: str, key: str) -> None:
        self.host = host
        self.key = key
        super().__init__(f"Host key desconocida para {host}. Llama a accept_host_key() para aceptar.")


class HostKeyMismatchError(Exception):
    """La clave del host cambio respecto a known_hosts. Posible ataque MITM.

    Se lanza cuando la clave publica recibida del host remoto no coincide
    con ninguna de las claves almacenadas en known_hosts. Esto puede indicar
    un ataque Man-in-the-Middle o un cambio legitimo de clave en el servidor.

    Args:
        host: IP o hostname del equipo remoto.
        old_key: Claves antiguas conocidas (truncadas para el mensaje).
        new_key: Nueva clave recibida (truncada para el mensaje).
    """

    def __init__(self, host: str, old_key: str = "", new_key: str = "") -> None:
        self.host = host
        self.old_key = old_key
        self.new_key = new_key
        super().__init__(
            f"ALERTA: La clave del host {host} ha cambiado. Posible ataque MITM. "
            f"Borra la entrada en known_hosts si estas seguro del cambio."
        )


class RemoteExecutor(ABC):
    """Clase base abstracta para ejecucion remota de comandos.

    Define la interfaz comun que deben implementar todos los transportes
    remotos (SSH, WinRM, etc.). Soporta el protocolo context manager
    (with) para garantizar la desconexion automatica.

    Atributos documentados via su propio docstring inline.
    """

    def __init__(self) -> None:
        self.host: str = ""
        self.username: str = ""
        self.password: str = ""
        self._connected: bool = False

    @abstractmethod
    def connect(self, host: str, username: str, password: str) -> None: ...

    @abstractmethod
    def disconnect(self) -> None: ...

    @abstractmethod
    def execute(self, command: str, timeout: int = 30) -> CommandResult: ...

    def close(self) -> None:
        self.disconnect()

    @property
    def connected(self) -> bool:
        return self._connected

    def __enter__(self) -> RemoteExecutor:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class SSHExecutor(RemoteExecutor):
    """Executor remoto via SSH usando paramiko con verificacion de claves de host.

    Implementa TOFU (Trust On First Use) mediante un archivo known_hosts
    local en .oraculum-inventory/. Si la clave del host es desconocida,
    lanza HostKeyUnknownError para que el caller decida si aceptarla.
    Si la clave cambio, lanza HostKeyMismatchError por posible MITM.

    Atributos documentados via su propio docstring inline.
    """
    def __init__(self, known_hosts_path: Path | None = None) -> None:
        super().__init__()
        self._client = None
        # Ruta al archivo known_hosts. Si no se proporciona, se usa
        # .oraculum-inventory/known_hosts como ubicacion por defecto.
        self._known_hosts_path = known_hosts_path

    def _get_known_hosts_path(self) -> Path:
        """Resuelve la ruta del archivo known_hosts."""
        if self._known_hosts_path is not None:
            return self._known_hosts_path
        return Path(".oraculum-inventory/known_hosts")

    def _load_host_keys(self) -> None:
        """Carga las claves conocidas desde el archivo known_hosts.

        Si el archivo no existe, se crea vacio y no se carga ninguna clave.
        El cliente siempre carga tambien las claves del sistema (~/.ssh/known_hosts).
        """
        known_hosts = self._get_known_hosts_path()
        self._client.load_system_host_keys()

        if not known_hosts.exists():
            known_hosts.parent.mkdir(parents=True, exist_ok=True)
            known_hosts.write_text("", encoding="utf-8")

        self._client.load_host_keys(str(known_hosts))

    def accept_host_key(self, host: str, key: str) -> None:
        """Añade la clave del host al archivo known_hosts (TOFU - Trust On First Use).

        El formato de key debe ser 'tipo base64', como lo devuelve HostKeyUnknown.
        """
        known_hosts_path = self._get_known_hosts_path()
        known_hosts_path.parent.mkdir(parents=True, exist_ok=True)

        with open(str(known_hosts_path), "a", encoding="utf-8") as f:
            f.write(f"{host} {key}\n")

        if self._client is not None:
            self._client.load_host_keys(str(known_hosts_path))

    def connect(self, host: str, username: str, password: str) -> None:
        import logging

        import paramiko

        logging.getLogger("paramiko").setLevel(logging.CRITICAL)

        self.host = host
        self.username = username
        self.password = password

        self._client = paramiko.SSHClient()

        # Cargamos known_hosts del proyecto y del sistema
        self._load_host_keys()

        # Usamos WarningPolicy que permite conectar pero emite warning.
        # Esto nos da acceso al transport tras la conexion para inspeccionar la clave.
        self._client.set_missing_host_key_policy(paramiko.WarningPolicy())

        self._client.connect(
            hostname=host,
            username=username,
            password=password,
            timeout=20,
            allow_agent=False,
            look_for_keys=False,
            banner_timeout=20,
            auth_timeout=20,
            disabled_algorithms={"pubkeys": []},
        )

        # Tras la conexion, verificamos manualmente la clave del host
        transport = self._client.get_transport()
        if transport is not None:
            remote_key = transport.get_remote_server_key()
            if remote_key is not None:
                key_type = remote_key.get_name()
                key_data = remote_key.get_base64()
                known_host_keys = self._client.get_host_keys()

                try:
                    host_keys = known_host_keys.lookup(host)
                except Exception:
                    host_keys = None

                if host_keys is None or len(host_keys) == 0:
                    # Host no conocido: TOFU pendiente
                    raise HostKeyUnknownError(host, f"{key_type} {key_data}")

                # Verificamos que la clave coincida con alguna conocida
                match_found = any(
                    known_key.get_base64() == key_data for known_key in host_keys
                )
                if not match_found:
                    old_keys = ", ".join(k.get_base64()[:32] + "..." for k in host_keys)
                    raise HostKeyMismatchError(
                        host,
                        old_key=old_keys,
                        new_key=f"{key_type} {key_data[:32]}...",
                    )

        self._connected = True

    def disconnect(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None
        self._connected = False

    def execute(self, command: str, timeout: int = 30) -> CommandResult:
        if not self._connected or self._client is None:
            return CommandResult(returncode=1, stdout="", stderr="Not connected")

        try:
            _stdin, stdout, stderr = self._client.exec_command(command, timeout=timeout)
            returncode = stdout.channel.recv_exit_status()
            return CommandResult(
                returncode=returncode,
                stdout=stdout.read().decode("utf-8", errors="replace").strip(),
                stderr=stderr.read().decode("utf-8", errors="replace").strip(),
            )
        except Exception as exc:
            return CommandResult(returncode=1, stdout="", stderr=str(exc))


class WinRMExecutor(RemoteExecutor):
    """Executor remoto via WinRM para hosts Windows.

    Intenta HTTPS (puerto 5986) primero para proteger las credenciales.
    Si falla, usa HTTP (puerto 5985) y emite un warning de seguridad.
    La validacion de certificados se desactiva porque en entornos LAN
    los servidores WinRM raramente tienen certificados de CA de confianza.

    Atributos documentados via su propio docstring inline.
    """
    # La validacion de certificados se desactiva porque ORACULUM es una herramienta
    # de solo lectura usada en LAN, donde los servidores WinRM raramente tienen
    # certificados firmados por una CA de confianza. Esto evita que el escaneo falle
    # en entornos internos sin PKI corporativa. Se emite un warning de logging
    # la primera vez que se usa HTTPS para informar al operador.
    _CERT_VALIDATION: str = "ignore"
    _https_warning_emitted: bool = False

    def __init__(self) -> None:
        super().__init__()
        self._session = None

    def connect(self, host: str, username: str, password: str, use_ssl: bool = True) -> None:
        """Conecta a un host Windows via WinRM.

        Si use_ssl=True (por defecto), intenta HTTPS (puerto 5986) primero.
        Si falla, intenta HTTP (puerto 5985) y emite un warning.
        Esto mitiga la exposicion de credenciales en texto plano (SEC-02).
        """
        import logging

        import winrm

        self.host = host
        self.username = username
        self.password = password

        if use_ssl:
            try:
                # Emitir warning informativo la primera vez que se usa HTTPS
                # para que el operador sepa que la validacion de certificados esta desactivada.
                if not WinRMExecutor._https_warning_emitted:
                    logging.warning(
                        "WinRM HTTPS: validacion de certificados desactivada (%s). "
                        "ORACULUM es una herramienta de solo lectura en LAN donde los "
                        "servidores WinRM raramente tienen CA de confianza.",
                        host,
                    )
                    WinRMExecutor._https_warning_emitted = True

                self._session = winrm.Session(
                    f"https://{host}:5986/wsman",
                    auth=(username, password),
                    transport="ntlm",
                    server_cert_validation=WinRMExecutor._CERT_VALIDATION,
                )
                # Verificamos que la conexion HTTPS funciona ejecutando un comando trivial
                response = self._session.run_cmd("ver")
                if response.status_code == 0:
                    self._connected = True
                    return
                # Si el comando fallo, intentamos HTTP
                self._session = None
            except Exception:
                self._session = None

            # Fallback a HTTP con warning de seguridad
            logging.getLogger("oraculum").warning(
                "WinRM HTTPS fallo para %s:5986. Usando HTTP (texto plano). "
                "Se recomienda configurar HTTPS en el host remoto.",
                host,
            )

        self._session = winrm.Session(
            f"http://{host}:5985/wsman",
            auth=(username, password),
            transport="ntlm",
        )
        self._connected = True

    def disconnect(self) -> None:
        self._session = None
        self._connected = False

    def execute(self, command: str, timeout: int = 30) -> CommandResult:
        if not self._connected or self._session is None:
            return CommandResult(returncode=1, stdout="", stderr="Not connected")

        try:
            encoded_cmd = f"cmd /c {command}"
            response = self._session.run_cmd(encoded_cmd)
            return CommandResult(
                returncode=response.status_code,
                stdout=response.std_out.decode("utf-8", errors="replace").strip(),
                stderr=response.std_err.decode("utf-8", errors="replace").strip(),
            )
        except Exception as exc:
            return CommandResult(returncode=1, stdout="", stderr=str(exc))


def get_executor(
    host: str,
    platform: str,
    username: str,
    password: str,
    use_ssl: bool = True,
    known_hosts_path: Path | None = None,
    auto_accept_host_key: bool = False,
) -> RemoteExecutor:
    """Fabrica y conecta el executor remoto adecuado segun la plataforma.

    Args:
        host: IP o hostname del equipo remoto.
        platform: 'windows', 'linux', o desconocida para autodeteccion.
        username: Usuario para la conexion.
        password: Contraseña para la conexion.
        use_ssl: Para WinRM, intentar HTTPS antes que HTTP.
        known_hosts_path: Ruta al archivo known_hosts para SSH.
        auto_accept_host_key: Si es True y se lanza HostKeyUnknownError,
            se acepta automaticamente la clave (TOFU) y se reintenta la conexion.
            Util en entornos como la webapp donde no hay interaccion de usuario.

    Returns:
        Executor ya conectado.

    Raises:
        ValueError: Si no se puede determinar la plataforma.
        HostKeyUnknownError: Si auto_accept_host_key=False y el host es desconocido.
    """
    plat = platform.strip().lower()

    if plat == "windows" or "win" in plat:
        executor: RemoteExecutor = WinRMExecutor()
        executor.connect(host, username, password, use_ssl=use_ssl)
    elif plat == "linux":
        executor = SSHExecutor(known_hosts_path=known_hosts_path)
        try:
            executor.connect(host, username, password)
        except HostKeyUnknownError as hk_exc:
            if auto_accept_host_key:
                # TOFU automatico: aceptar la clave del host y reconectar
                executor.accept_host_key(hk_exc.host, hk_exc.key)
                executor.connect(host, username, password)
            else:
                raise
    else:
        detected, _ = platform_detect_remote(host, username, password)
        if detected == "Windows":
            executor = WinRMExecutor()
            executor.connect(host, username, password, use_ssl=use_ssl)
        elif detected == "Linux":
            executor = SSHExecutor(known_hosts_path=known_hosts_path)
            try:
                executor.connect(host, username, password)
            except HostKeyUnknownError as hk_exc:
                if auto_accept_host_key:
                    # TOFU automatico: aceptar la clave del host y reconectar
                    executor.accept_host_key(hk_exc.host, hk_exc.key)
                    executor.connect(host, username, password)
                else:
                    raise
        else:
            raise ValueError(
                f"No se pudo determinar el executor para la plataforma: {platform} (detectado: {detected})"
            )

    return executor
