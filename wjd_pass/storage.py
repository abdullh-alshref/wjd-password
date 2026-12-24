"""Encrypted vault persistence, sessions, and backup helpers."""

from __future__ import annotations

import base64
import json
import os
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from wjd_pass.crypto import (
    KEY_LEN,
    MAGIC,
    SALT_LEN,
    decrypt_vault,
    decrypt_with_key,
    derive_key,
    encrypt_vault,
    encrypt_with_key,
)

DATA_DIR = Path.home() / ".wjd_pass"
DEFAULT_VAULT_PATH = Path(os.environ.get("WJD_VAULT_PATH", DATA_DIR / "vault.enc"))
DEFAULT_SESSION_PATH = Path(os.environ.get("WJD_SESSION_PATH", DATA_DIR / "session.json"))
BACKUP_DIR = Path(os.environ.get("WJD_BACKUP_DIR", DATA_DIR / "backups"))
SESSION_TTL_SECONDS = 300
VAULT_VERSION = 2
HISTORY_LIMIT = 5


def now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def vault_exists(path: Path = DEFAULT_VAULT_PATH) -> bool:
    return path.exists()


def read_vault_salt(path: Path = DEFAULT_VAULT_PATH) -> bytes:
    blob = path.read_bytes()
    if not blob.startswith(MAGIC):
        raise ValueError("Invalid vault format")
    offset = len(MAGIC)
    salt = blob[offset : offset + SALT_LEN]
    if len(salt) != SALT_LEN:
        raise ValueError("Invalid vault format")
    return salt


def normalize_vault(data: Any) -> dict:
    """Upgrade/repair vault data in memory to the latest schema.

    Old vaults with only ``username`` and ``password`` fields are upgraded
    transparently; nothing is written until the next save.
    """
    if not isinstance(data, dict):
        raise ValueError("Vault data is corrupted")
    data.setdefault("version", VAULT_VERSION)
    try:
        current_version = int(data.get("version", 1))
    except (TypeError, ValueError):
        current_version = 1
    data["version"] = max(current_version, VAULT_VERSION)
    data.setdefault("created_at", now_iso())
    data.setdefault("updated_at", data["created_at"])
    entries = data.get("entries")
    if not isinstance(entries, dict):
        entries = {}
        data["entries"] = entries

    for name, raw in list(entries.items()):
        if not isinstance(raw, dict):
            continue
        created = raw.get("created_at") or data["created_at"]
        updated = raw.get("updated_at") or created
        raw.setdefault("username", "")
        raw.setdefault("password", "")
        raw.setdefault("url", "")
        raw.setdefault("notes", "")
        tags = raw.get("tags", [])
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]
        raw["tags"] = sorted({str(t).strip() for t in tags if str(t).strip()})
        raw.setdefault("created_at", created)
        raw.setdefault("updated_at", updated)
        raw.setdefault("password_updated_at", updated)
        history = raw.get("history", [])
        if not isinstance(history, list):
            history = []
        raw["history"] = history[-HISTORY_LIMIT:]
        entries[name] = raw

    return data


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _write_atomic_bytes(data: bytes, path: Path) -> None:
    _ensure_private_dir(path.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp.", dir=str(path.parent))
    try:
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            else:
                os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
        try:
            dir_fd = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _secure_unlink(path: Path) -> None:
    """Best-effort overwrite before removing a sensitive file."""
    try:
        size = path.stat().st_size
        if size > 0:
            with open(path, "r+b") as f:
                f.write(b"\x00" * size)
                f.flush()
                os.fsync(f.fileno())
    except OSError:
        pass
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _serialize(data: dict, *, touch: bool = True) -> bytes:
    data = normalize_vault(data)
    if touch:
        data["updated_at"] = now_iso()
    return json.dumps(data, ensure_ascii=False, sort_keys=True).encode("utf-8")


def save_vault(data: dict, master_password: str, path: Path = DEFAULT_VAULT_PATH) -> None:
    blob = encrypt_vault(_serialize(data), master_password)
    _write_atomic_bytes(blob, path)


def save_vault_with_key(data: dict, key: bytes, salt: bytes, path: Path = DEFAULT_VAULT_PATH) -> None:
    blob = encrypt_with_key(_serialize(data), key, salt)
    _write_atomic_bytes(blob, path)


def _deserialize(plaintext: bytes) -> dict:
    data = json.loads(plaintext.decode("utf-8"))
    return normalize_vault(data)


def load_vault(master_password: str, path: Path = DEFAULT_VAULT_PATH) -> dict:
    blob = path.read_bytes()
    plaintext = decrypt_vault(blob, master_password)
    return _deserialize(plaintext)


def load_vault_with_key(key: bytes, path: Path = DEFAULT_VAULT_PATH) -> dict:
    blob = path.read_bytes()
    plaintext = decrypt_with_key(blob, key)
    return _deserialize(plaintext)


def create_session(
    master_password: str,
    ttl_seconds: int = SESSION_TTL_SECONDS,
    vault_path: Path = DEFAULT_VAULT_PATH,
    session_path: Path = DEFAULT_SESSION_PATH,
) -> None:
    if ttl_seconds <= 0:
        raise ValueError("Session TTL must be positive")
    salt = read_vault_salt(vault_path)
    key = derive_key(master_password, salt)
    _ = load_vault_with_key(key, vault_path)  # verify master password first
    payload = {
        "expires_at": time.time() + ttl_seconds,
        "key_b64": base64.b64encode(key).decode("ascii"),
        "salt_b64": base64.b64encode(salt).decode("ascii"),
    }
    try:
        _write_atomic_bytes(json.dumps(payload).encode("utf-8"), session_path)
    finally:
        payload["key_b64"] = ""
        payload["salt_b64"] = ""
        payload.clear()


def session_remaining(session_path: Path = DEFAULT_SESSION_PATH) -> int:
    """Seconds remaining in the active session, or 0 if none/expired."""
    if not session_path.exists():
        return 0
    try:
        payload = json.loads(session_path.read_text(encoding="utf-8"))
        remaining = int(float(payload["expires_at"]) - time.time())
        return max(remaining, 0)
    except Exception:
        return 0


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
        if len(key) != KEY_LEN or len(salt) != SALT_LEN:
            clear_session(session_path)
            return None
        return key, salt
    except Exception:
        clear_session(session_path)
        return None
    finally:
        try:
            payload["key_b64"] = ""
            payload["salt_b64"] = ""
            payload.clear()
        except Exception:
            pass


def clear_session(session_path: Path = DEFAULT_SESSION_PATH) -> None:
    _secure_unlink(session_path)


def create_backup(
    vault_path: Path = DEFAULT_VAULT_PATH,
    backup_dir: Path = BACKUP_DIR,
) -> Path:
    """Copy the encrypted vault into a timestamped backup file (0600)."""
    if not vault_exists(vault_path):
        raise FileNotFoundError("Vault not found")
    _ensure_private_dir(backup_dir)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    target = backup_dir / f"vault-{stamp}.enc"
    counter = 1
    while target.exists():
        target = backup_dir / f"vault-{stamp}-{counter}.enc"
        counter += 1
    _write_atomic_bytes(vault_path.read_bytes(), target)
    return target


def replace_vault_from_file(source: Path, vault_path: Path = DEFAULT_VAULT_PATH) -> None:
    """Safely install an already-verified encrypted vault file."""
    _write_atomic_bytes(source.read_bytes(), vault_path)


def export_vault_file(
    destination: Path,
    vault_path: Path = DEFAULT_VAULT_PATH,
    *,
    overwrite: bool = False,
) -> Path:
    """Write an encrypted copy of the vault to an arbitrary path (mode 0600)."""
    if not vault_exists(vault_path):
        raise FileNotFoundError("Vault not found")
    destination = destination.expanduser()
    if destination.exists() and not overwrite:
        raise FileExistsError(f"{destination} already exists (use --force to overwrite)")
    _write_atomic_bytes(vault_path.read_bytes(), destination)
    return destination
