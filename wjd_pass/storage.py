import base64
import json
import os
import tempfile
import time
from pathlib import Path
from wjd_pass.crypto import (
    MAGIC,
    SALT_LEN,
    decrypt_vault,
    decrypt_with_key,
    derive_key,
    encrypt_vault,
    encrypt_with_key,
)

DEFAULT_VAULT_PATH = Path.home() / ".wjd_pass" / "vault.enc"
DEFAULT_SESSION_PATH = Path.home() / ".wjd_pass" / "session.json"
SESSION_TTL_SECONDS = 300


def vault_exists(path: Path = DEFAULT_VAULT_PATH) -> bool:
    return path.exists()


def read_vault_salt(path: Path = DEFAULT_VAULT_PATH) -> bytes:
    blob = path.read_bytes()
    if not blob.startswith(MAGIC):
        raise ValueError("Invalid vault format")
    offset = len(MAGIC)
    return blob[offset : offset + SALT_LEN]


def _write_atomic_bytes(data: bytes, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass

    fd, tmp_name = tempfile.mkstemp(prefix=".tmp.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def save_vault(data: dict, master_password: str, path: Path = DEFAULT_VAULT_PATH) -> None:
    plaintext = json.dumps(data, ensure_ascii=False).encode("utf-8")
    blob = encrypt_vault(plaintext, master_password)
    _write_atomic_bytes(blob, path)


def save_vault_with_key(data: dict, key: bytes, salt: bytes, path: Path = DEFAULT_VAULT_PATH) -> None:
    plaintext = json.dumps(data, ensure_ascii=False).encode("utf-8")
    blob = encrypt_with_key(plaintext, key, salt)
    _write_atomic_bytes(blob, path)


def load_vault(master_password: str, path: Path = DEFAULT_VAULT_PATH) -> dict:
    blob = path.read_bytes()
    plaintext = decrypt_vault(blob, master_password)
    return json.loads(plaintext.decode("utf-8"))


def load_vault_with_key(key: bytes, path: Path = DEFAULT_VAULT_PATH) -> dict:
    blob = path.read_bytes()
    plaintext = decrypt_with_key(blob, key)
    return json.loads(plaintext.decode("utf-8"))


def create_session(master_password: str, ttl_seconds: int = SESSION_TTL_SECONDS, vault_path: Path = DEFAULT_VAULT_PATH, session_path: Path = DEFAULT_SESSION_PATH) -> None:
    salt = read_vault_salt(vault_path)
    key = derive_key(master_password, salt)
    _ = load_vault_with_key(key, vault_path)
    payload = {
        "expires_at": time.time() + ttl_seconds,
        "key_b64": base64.b64encode(key).decode("ascii"),
        "salt_b64": base64.b64encode(salt).decode("ascii"),
    }
    _write_atomic_bytes(json.dumps(payload).encode("utf-8"), session_path)


def get_active_session(session_path: Path = DEFAULT_SESSION_PATH) -> tuple[bytes, bytes] | None:
    if not session_path.exists():
        return None
    try:
        payload = json.loads(session_path.read_text(encoding="utf-8"))
        expires_at = float(payload["expires_at"])
        if time.time() >= expires_at:
            clear_session(session_path)
            return None
        key = base64.b64decode(payload["key_b64"])
        salt = base64.b64decode(payload["salt_b64"])
        return key, salt
    except Exception:
        clear_session(session_path)
        return None


def clear_session(session_path: Path = DEFAULT_SESSION_PATH) -> None:
    try:
        session_path.unlink(missing_ok=True)
    except OSError:
        pass
