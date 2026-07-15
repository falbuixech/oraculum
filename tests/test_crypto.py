from __future__ import annotations

import base64
import os
import tempfile
from pathlib import Path

from cryptography.fernet import Fernet

from oraculum.crypto import (
    decrypt_credentials,
    derive_key,
    encrypt_credentials,
    load_or_create_keyfile,
)


class TestDeriveKey:
    """Pruebas de derive_key."""

    def test_returns_32_bytes(self) -> None:
        key = derive_key("my-secret-passphrase", b"1234567890abcdef")
        assert len(key) == 32
        assert isinstance(key, bytes)

    def test_different_passphrases_produce_different_keys(self) -> None:
        salt = b"fixed_salt_12345"
        key1 = derive_key("passphrase1", salt)
        key2 = derive_key("passphrase2", salt)
        assert key1 != key2

    def test_different_salts_produce_different_keys(self) -> None:
        key1 = derive_key("same-pass", b"1111111111111111")
        key2 = derive_key("same-pass", b"2222222222222222")
        assert key1 != key2

    def test_same_inputs_produce_same_key(self) -> None:
        key1 = derive_key("test123", b"consistent_salt")
        key2 = derive_key("test123", b"consistent_salt")
        assert key1 == key2

    def test_handles_unicode_passphrase(self) -> None:
        key = derive_key("caf\u00e9\u00f1o", b"1234567890abcdef")
        assert len(key) == 32

    def test_handles_empty_passphrase(self) -> None:
        key = derive_key("", b"1234567890abcdef")
        assert len(key) == 32

    def test_600k_iterations_are_used(self) -> None:
        """Verifica que las iteraciones de PBKDF2 son 600000 (REV-01)."""
        # Derivamos con los parametros exactos que usa derive_key internamente
        import hashlib
        salt = b"1234567890abcdef"
        key = derive_key("test-pass", salt)
        # Verificamos que el resultado es reproducible con 600000 iteraciones
        expected = hashlib.pbkdf2_hmac("sha256", b"test-pass", salt, 600000, dklen=32)
        assert key == expected


class TestEncryptDecrypt:
    """Pruebas de encrypt_credentials y decrypt_credentials (REV-05: reciben Fernet)."""

    def test_roundtrip_simple_text(self) -> None:
        fernet = Fernet(Fernet.generate_key())
        plaintext = "password123"
        encrypted = encrypt_credentials(plaintext, fernet)
        decrypted = decrypt_credentials(encrypted, fernet)
        assert decrypted == plaintext

    def test_roundtrip_special_characters(self) -> None:
        fernet = Fernet(Fernet.generate_key())
        plaintext = "P@ssw0rd!#$%^&*()_+{}/\\"
        encrypted = encrypt_credentials(plaintext, fernet)
        decrypted = decrypt_credentials(encrypted, fernet)
        assert decrypted == plaintext

    def test_roundtrip_unicode(self) -> None:
        fernet = Fernet(Fernet.generate_key())
        plaintext = "contrase\u00f1a_\u2603_\u00e9l"
        encrypted = encrypt_credentials(plaintext, fernet)
        decrypted = decrypt_credentials(encrypted, fernet)
        assert decrypted == plaintext

    def test_different_fernets_fail_decryption(self) -> None:
        fernet1 = Fernet(Fernet.generate_key())
        fernet2 = Fernet(Fernet.generate_key())
        encrypted = encrypt_credentials("secret", fernet1)
        with __import__("pytest").raises(Exception):
            decrypt_credentials(encrypted, fernet2)

    def test_encrypted_output_is_different_each_time(self) -> None:
        fernet = Fernet(Fernet.generate_key())
        e1 = encrypt_credentials("same-text", fernet)
        e2 = encrypt_credentials("same-text", fernet)
        # Fernet incluye timestamp, por lo que cada cifrado produce token diferente
        assert e1 != e2
        # Pero ambos descifran al mismo texto
        assert decrypt_credentials(e1, fernet) == "same-text"
        assert decrypt_credentials(e2, fernet) == "same-text"


class TestLoadOrCreateKeyfile:
    """Pruebas de load_or_create_keyfile (REV-05: devuelve tuple[Fernet, bytes])."""

    def test_creates_keyfile_and_returns_fernet_and_bytes(self, monkeypatch) -> None:
        """Simula la creacion de un .keyfile sin interaccion del usuario."""
        getpass_calls = [0]

        def mock_getpass(prompt: str = "") -> str:
            getpass_calls[0] += 1
            return "my-test-passphrase"

        monkeypatch.setattr("oraculum.crypto.getpass.getpass", mock_getpass)

        with tempfile.TemporaryDirectory() as tmpdir:
            base_dir = Path(tmpdir)
            fernet, raw_key = load_or_create_keyfile(base_dir)

            # REV-05: devuelve (Fernet, bytes)
            assert isinstance(fernet, Fernet)
            assert isinstance(raw_key, bytes)
            assert len(raw_key) == 32  # 32 bytes raw = clave Fernet
            assert (base_dir / ".keyfile").exists()

            # Verificar que el Fernet funciona (roundtrip)
            encrypted = encrypt_credentials("test-value", fernet)
            assert decrypt_credentials(encrypted, fernet) == "test-value"

    def test_keyfile_has_correct_format(self, monkeypatch) -> None:
        """Verifica que el archivo .keyfile tiene el formato correcto."""

        def mock_getpass(prompt: str = "") -> str:
            return "test-pass"

        monkeypatch.setattr("oraculum.crypto.getpass.getpass", mock_getpass)

        with tempfile.TemporaryDirectory() as tmpdir:
            base_dir = Path(tmpdir)
            fernet, raw_key = load_or_create_keyfile(base_dir)

            content = (base_dir / ".keyfile").read_text(encoding="utf-8").strip()
            lines = content.splitlines()

            # Dos lineas: salt (base64) y clave interna cifrada (base64 Fernet)
            assert len(lines) == 2

            # Primera linea es salt en base64
            salt = base64.b64decode(lines[0])
            assert len(salt) == 16

            # Segunda linea es token Fernet valido
            assert len(lines[1]) > 0

            # Verificar que el objeto Fernet puede cifrar y descifrar
            encrypted = encrypt_credentials("roundtrip-test", fernet)
            assert decrypt_credentials(encrypted, fernet) == "roundtrip-test"

    def test_keyfile_rejects_mismatched_passphrases(self, monkeypatch) -> None:
        """Verifica que passphrases que no coinciden lanzan error."""
        counter = [0]

        def mock_getpass(prompt: str = "") -> str:
            counter[0] += 1
            if counter[0] == 1:
                return "pass1"
            return "pass2"

        monkeypatch.setattr("oraculum.crypto.getpass.getpass", mock_getpass)

        with tempfile.TemporaryDirectory() as tmpdir:
            base_dir = Path(tmpdir)
            with __import__("pytest").raises(ValueError, match="coinciden"):
                load_or_create_keyfile(base_dir)

    def test_keyfile_permissions_0600(self, monkeypatch) -> None:
        """Verifica que el archivo .keyfile se crea con permisos 0o600 (REV-12)."""
        def mock_getpass(prompt: str = "") -> str:
            return "test-perm-pass"

        monkeypatch.setattr("oraculum.crypto.getpass.getpass", mock_getpass)

        with tempfile.TemporaryDirectory() as tmpdir:
            base_dir = Path(tmpdir)
            load_or_create_keyfile(base_dir)

            keyfile_path = base_dir / ".keyfile"
            assert keyfile_path.exists()

            # En Windows, os.chmod/chmod tiene comportamiento limitado,
            # pero en POSIX debe ser 0o600 (S_IRUSR | S_IWUSR)
            file_stat = keyfile_path.stat()
            if os.name != "nt":
                # Solo verificamos en POSIX (Linux/macOS)
                mode = file_stat.st_mode & 0o777
                assert mode == 0o600, f"Esperado 0o600, obtenido {oct(mode)}"

    def test_load_existing_keyfile_returns_fernet(self, monkeypatch) -> None:
        """Verifica que cargar un .keyfile existente devuelve (Fernet, bytes) funcionando."""
        # Primero creamos un keyfile
        def mock_getpass_create(prompt: str = "") -> str:
            return "create-pass"

        monkeypatch.setattr("oraculum.crypto.getpass.getpass", mock_getpass_create)

        with tempfile.TemporaryDirectory() as tmpdir:
            base_dir = Path(tmpdir)
            fernet_created, raw_key_created = load_or_create_keyfile(base_dir)

            # Ciframos algo con el Fernet creado para tener una referencia
            test_value = "sensitive-data-to-store"
            encrypted_value = encrypt_credentials(test_value, fernet_created)

            # Ahora simulamos cargar el keyfile con la misma passphrase
            def mock_getpass_load(prompt: str = "") -> str:
                return "create-pass"

            monkeypatch.setattr("oraculum.crypto.getpass.getpass", mock_getpass_load)

            # El archivo ya existe, deberia cargarlo
            fernet_loaded, raw_key_loaded = load_or_create_keyfile(base_dir)

            # El raw_key deberia ser el mismo
            assert raw_key_created == raw_key_loaded

            # El Fernet cargado deberia poder descifrar lo que cifro el Fernet creado
            decrypted = decrypt_credentials(encrypted_value, fernet_loaded)
            assert decrypted == test_value
