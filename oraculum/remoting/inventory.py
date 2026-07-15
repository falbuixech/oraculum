from __future__ import annotations

import contextlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

# Importamos las funciones refactorizadas que reciben Fernet directamente
from oraculum.crypto import Fernet, decrypt_credentials, encrypt_credentials
from oraculum.utils import ping_host


class MachineInventory:
    def __init__(self, base_dir: str | Path | None = None) -> None:
        if base_dir is None:
            base_dir = Path(".oraculum-inventory")
        self._dir = Path(base_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._machines_path = self._dir / "machines.json"
        self._ensure_file(self._machines_path, [])

    def _ensure_file(self, path: Path, default: object) -> None:
        if not path.exists():
            path.write_text(json.dumps(default, indent=2), encoding="utf-8")

    def _read_machines(self) -> list[dict]:
        data = json.loads(self._machines_path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []

    def _write_machines(self, data: list[dict]) -> None:
        self._machines_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def add_machine(self, hostname: str, ip: str, platform: str) -> str:
        machines = self._read_machines()
        machine_id = str(uuid.uuid4())[:8]
        entry = {
            "id": machine_id,
            "hostname": hostname,
            "ip": ip,
            "platform": platform,
            "status": "unknown",
            "last_scanned": None,
            "last_score": None,
        }
        machines.append(entry)
        self._write_machines(machines)
        return machine_id

    def remove_machine(self, machine_id: str) -> bool:
        machines = self._read_machines()
        filtered = [m for m in machines if m.get("id") != machine_id]
        if len(filtered) == len(machines):
            return False
        self._write_machines(filtered)
        return True

    def update_machine(self, machine_id: str, hostname: str | None = None, ip: str | None = None, platform: str | None = None) -> bool:
        machines = self._read_machines()
        for m in machines:
            if m.get("id") == machine_id:
                if hostname is not None:
                    m["hostname"] = hostname
                if ip is not None:
                    m["ip"] = ip
                if platform is not None:
                    m["platform"] = platform
                self._write_machines(machines)
                return True
        return False

    def get_machines(self) -> list[dict]:
        return self._read_machines()

    def get_machine(self, machine_id: str) -> dict | None:
        for m in self._read_machines():
            if m.get("id") == machine_id:
                return m
        return None

    def update_machine_status(self) -> None:
        machines = self._read_machines()
        for m in machines:
            ip = m.get("ip", "")
            if ip and ping_host(ip):
                m["status"] = "online"
            else:
                m["status"] = "offline" if ip else "unknown"
        self._write_machines(machines)

    def update_machine_scan(self, machine_id: str, score: int) -> None:
        machines = self._read_machines()
        for m in machines:
            if m.get("id") == machine_id:
                m["last_scanned"] = datetime.now(UTC).isoformat(timespec="seconds")
                m["last_score"] = score
                break
        self._write_machines(machines)


class CredentialStore:
    def __init__(
        self,
        base_dir: str | Path | None = None,
        fernet: Fernet | None = None,
        key: bytes | None = None,
    ) -> None:
        """Inicializa el almacen de credenciales.

        Se acepta un objeto Fernet (via preferida, refactor REV-05/REV-07)
        o una clave raw como fallback para compatibilidad hacia atras.

        Si ambos se proporcionan, se usa Fernet.
        Si se proporciona un Fernet, las contraseñas se cifran/descifran con el.
        Si se proporciona solo key, se usa el mecanismo heredado.
        Si ninguno se proporciona, el comportamiento es sin cifrado (compatibilidad hacia atras).

        Args:
            base_dir: Directorio base para el almacen. Por defecto .oraculum-inventory.
            fernet: Objeto Fernet inicializado con la clave de cifrado (preferido).
            key: Clave Fernet raw de 32 bytes (fallback heredado).
        """
        if base_dir is None:
            base_dir = Path(".oraculum-inventory")
        self._dir = Path(base_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._creds_path = self._dir / "credentials.json"
        self._fernet = fernet
        self._key = key
        self._ensure_file(self._creds_path, [])

    def _ensure_file(self, path: Path, default: object) -> None:
        if not path.exists():
            path.write_text(json.dumps(default, indent=2), encoding="utf-8")

    def _read_creds(self) -> list[dict]:
        data = json.loads(self._creds_path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []

    def _write_creds(self, data: list[dict]) -> None:
        self._creds_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def add_credentials(self, machine_id: str, username: str, password: str) -> None:
        creds = self._read_creds()
        # Preferimos Fernet sobre key para cifrar
        if self._fernet is not None:
            stored_password = encrypt_credentials(password, self._fernet)
        elif self._key is not None:
            stored_password = self._encrypt_legacy(password, self._key)
        else:
            stored_password = password
        for entry in creds:
            if entry.get("machine_id") == machine_id:
                entry["username"] = username
                entry["password"] = stored_password
                entry["encrypted"] = self._fernet is not None or self._key is not None
                self._write_creds(creds)
                return
        creds.append({
            "machine_id": machine_id,
            "username": username,
            "password": stored_password,
            "encrypted": self._fernet is not None or self._key is not None,
        })
        self._write_creds(creds)

    def get_credentials(self, machine_id: str) -> dict | None:
        for entry in self._read_creds():
            if entry.get("machine_id") == machine_id:
                result = dict(entry)
                # Si los datos estan cifrados y tenemos mecanismo de descifrado
                if result.get("encrypted"):
                    with contextlib.suppress(Exception):
                        if self._fernet is not None:
                            result["password"] = decrypt_credentials(result["password"], self._fernet)
                        elif self._key is not None:
                            result["password"] = self._decrypt_legacy(result["password"], self._key)
                return result
        return None

    def remove_credentials(self, machine_id: str) -> bool:
        creds = self._read_creds()
        filtered = [c for c in creds if c.get("machine_id") != machine_id]
        if len(filtered) == len(creds):
            return False
        self._write_creds(filtered)
        return True

    @staticmethod
    def _encrypt_legacy(plaintext: str, key: bytes) -> str:
        """Mecanismo heredado de cifrado (compatibilidad hacia atras).
        
        Construye un Fernet a partir de la clave raw para cifrar.
        Mantenido para compatibilidad con credenciales almacenadas antes del refactor REV-05.
        """
        import base64 as _base64
        _fernet = Fernet(_base64.urlsafe_b64encode(key))
        return _fernet.encrypt(plaintext.encode()).decode()

    @staticmethod
    def _decrypt_legacy(ciphertext: str, key: bytes) -> str:
        """Mecanismo heredado de descifrado (compatibilidad hacia atras).
        
        Construye un Fernet a partir de la clave raw para descifrar.
        Mantenido para compatibilidad con credenciales almacenadas antes del refactor REV-05.
        """
        import base64 as _base64
        _fernet = Fernet(_base64.urlsafe_b64encode(key))
        return _fernet.decrypt(ciphertext.encode()).decode()
