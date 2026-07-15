from __future__ import annotations

import base64
import getpass
import hashlib
import os
import stat
from pathlib import Path

# cryptography es dependencia transitiva de paramiko/pywinrm,
# por lo que no se añade como dependencia directa nueva.
from cryptography.fernet import Fernet


def derive_key(passphrase: str, salt: bytes) -> bytes:
    """Deriva una clave de 32 bytes a partir de una passphrase y salt usando PBKDF2-HMAC-SHA256.

    Se usan 600000 iteraciones, valor recomendado por OWASP para PBKDF2-SHA256 en 2026+.
    El salt debe ser aleatorio y unico por archivo de claves.
    """
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, 600000, dklen=32)


def encrypt_credentials(plaintext: str, fernet: Fernet) -> str:
    """Cifra una cadena de texto usando el objeto Fernet proporcionado.

    La encriptacion se delega completamente al objeto Fernet, que ya contiene
    la clave internamente. Devuelve el token Fernet como cadena (base64).

    Args:
        plaintext: Texto a cifrar.
        fernet: Instancia de Fernet inicializada con la clave de cifrado.

    Returns:
        Token Fernet serializado como string.
    """
    return fernet.encrypt(plaintext.encode()).decode()


def decrypt_credentials(ciphertext: str, fernet: Fernet) -> str:
    """Descifra un token Fernet usando el objeto Fernet proporcionado.

    Lanza cryptography.fernet.InvalidToken si la clave o el token son invalidos.

    Args:
        ciphertext: Token Fernet serializado.
        fernet: Instancia de Fernet inicializada con la clave de cifrado.

    Returns:
        Texto original descifrado.
    """
    return fernet.decrypt(ciphertext.encode()).decode()


def load_or_create_keyfile(base_dir: Path) -> tuple[Fernet, bytes]:
    """Carga o crea el archivo de claves .keyfile en el directorio base.

    Flujo:
    1. Si .keyfile ya existe:
       a. Solicita la passphrase al usuario.
       b. Lee el salt y la clave interna cifrada del archivo.
       c. Deriva la clave con PBKDF2 y descifra la clave Fernet interna.
       d. Devuelve (Fernet, raw_key) -- objeto Fernet + clave en bytes raw.

    2. Si .keyfile NO existe:
       a. Solicita una nueva passphrase al usuario.
       b. Genera un salt aleatorio de 16 bytes.
       c. Deriva una clave de cifrado con PBKDF2.
       d. Genera una clave Fernet interna aleatoria con Fernet.generate_key().
       e. Cifra la clave Fernet interna con la clave derivada de la passphrase.
       f. Guarda salt + clave_interna_cifrada en .keyfile (en base64).
       g. Establece permisos 0o600 (solo lectura/escritura para el propietario).
       h. Devuelve (Fernet, raw_key) -- objeto Fernet + clave en bytes raw.

    El archivo .keyfile contiene dos lineas:
      - Linea 1: salt en base64
      - Linea 2: clave Fernet interna cifrada en base64
    """
    keyfile_path = base_dir / ".keyfile"

    if keyfile_path.exists():
        # Modo carga: descifrar la clave existente
        passphrase = getpass.getpass("Passphrase del archivo de claves (.keyfile): ")
        lines = keyfile_path.read_text(encoding="utf-8").strip().splitlines()
        if len(lines) != 2:
            raise ValueError("Archivo .keyfile corrupto: formato invalido.")

        salt = base64.b64decode(lines[0])
        encrypted_inner_key = lines[1]
        derived = derive_key(passphrase, salt)

        # Construimos un Fernet temporal con la clave derivada para descifrar
        # la clave Fernet interna almacenada
        derived_fernet = Fernet(base64.urlsafe_b64encode(derived))
        inner_key_b64 = decrypt_credentials(encrypted_inner_key, derived_fernet)
        # inner_key_b64 ya es la clave Fernet en base64; la decodificamos a bytes raw
        raw_key = base64.urlsafe_b64decode(inner_key_b64)

        # Creamos el objeto Fernet con la clave descifrada
        inner_fernet = Fernet(inner_key_b64.encode() if isinstance(inner_key_b64, str) else inner_key_b64)
        return inner_fernet, raw_key
    else:
        # Modo creacion: generar nueva clave
        print("Creando nuevo archivo de claves (.keyfile)")
        passphrase = getpass.getpass("Nueva passphrase: ")
        passphrase_confirm = getpass.getpass("Confirmar passphrase: ")
        if passphrase != passphrase_confirm:
            raise ValueError("Las passphrases no coinciden.")

        salt = os.urandom(16)
        derived = derive_key(passphrase, salt)

        # Generamos una clave Fernet interna usando la API de Fernet
        inner_key = Fernet.generate_key()
        inner_key_b64 = inner_key.decode()  # clave Fernet en base64 como string

        # Construimos un Fernet temporal con la clave derivada para cifrar
        # la clave Fernet interna
        derived_fernet = Fernet(base64.urlsafe_b64encode(derived))
        encrypted_inner = encrypt_credentials(inner_key_b64, derived_fernet)

        # Guardamos salt (base64) y clave interna cifrada
        keyfile_path.write_text(
            base64.b64encode(salt).decode() + "\n" + encrypted_inner + "\n",
            encoding="utf-8",
        )

        # Establecemos permisos restrictivos: solo el propietario puede leer/escribir (0o600)
        # Esto evita que otros usuarios del sistema accedan al archivo de claves.
        keyfile_path.chmod(stat.S_IRUSR | stat.S_IWUSR)  # 0o600 en POSIX

        # Devolvemos el objeto Fernet y la clave raw (32 bytes)
        raw_key = base64.urlsafe_b64decode(inner_key)
        return Fernet(inner_key), raw_key
