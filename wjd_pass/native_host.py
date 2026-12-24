"""Native messaging host for the local wjd password browser extension.

The host speaks the browser native messaging protocol over stdin/stdout.  It
never opens a network socket and never prints anything except framed protocol
messages to stdout.  Every credential read/write operation requires an active,
unexpired wjd unlock session; the host never prompts for or stores the master
password itself.

Caller verification is defence in depth on top of the browser-enforced native
host manifest allow-list:

* Chromium passes ``chrome-extension://<extension-id>/`` as the first argument
  (plus ``--parent-window=...`` on Windows).
* Firefox passes the absolute path of the host manifest followed by the add-on
  ID declared in ``browser_specific_settings.gecko.id``.
"""

from __future__ import annotations

import json
import ntpath
import os
import struct
import sys
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidTag

from wjd_pass import storage
from wjd_pass.bridge import EXTENSION_ID, FIREFOX_EXTENSION_ID, NATIVE_HOST_NAME
from wjd_pass.generator import password_strength

MAX_MESSAGE_BYTES = 1024 * 1024
MAX_SERVICE_LEN = 256
MAX_USERNAME_LEN = 1024
MAX_PASSWORD_LEN = 4096
MAX_URL_LEN = 2048

_CHROMIUM_ORIGIN = f"chrome-extension://{EXTENSION_ID}"
_ALLOWED_HOST_MANIFEST_NAMES = {
    f"{NATIVE_HOST_NAME}.json",
    f"{NATIVE_HOST_NAME}.firefox.json",
}


class ProtocolError(Exception):
    """Raised when a native messaging frame is malformed."""


class HostError(Exception):
    """A safe, user-facing error returned to the extension."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _error(code: str, message: str) -> dict:
    return {"ok": False, "code": code, "message": message}


def read_message(stream) -> dict | None:
    """Read one length-prefixed JSON message; return None on clean EOF."""
    header = stream.read(4)
    if not header:
        return None
    if len(header) != 4:
        raise ProtocolError("Truncated message header")
    (length,) = struct.unpack("<I", header)
    if length == 0 or length > MAX_MESSAGE_BYTES:
        raise ProtocolError("Invalid message length")
    body = stream.read(length)
    if len(body) != length:
        raise ProtocolError("Truncated message body")
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("Invalid JSON message") from exc


def write_message(stream, payload: dict) -> None:
    """Write one length-prefixed JSON message."""
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    stream.write(struct.pack("<I", len(body)))
    stream.write(body)
    stream.flush()


def _require_unlocked() -> tuple[bytes, bytes, dict]:
    if not storage.vault_exists():
        raise HostError("not_initialized", "Vault is not initialized. Run: wjd init")
    session = storage.get_active_session()
    if session is None:
        raise HostError("locked", "Vault is locked. Run: wjd unlock")
    key, salt = session
    try:
        data = storage.load_vault_with_key(key)
    except InvalidTag as exc:
        storage.clear_session()
        raise HostError(
            "locked", "Vault session is no longer valid. Run: wjd unlock"
        ) from exc
    except (ValueError, OSError) as exc:
        raise HostError("vault_error", "Vault could not be read.") from exc
    return key, salt, data


def _string_field(
    payload: dict,
    key: str,
    *,
    default: str = "",
    max_length: int,
    required: bool = False,
) -> str:
    value = payload.get(key, default)
    if value is None:
        value = default
    if not isinstance(value, str):
        raise HostError("invalid_request", f"Field '{key}' must be a string.")
    if len(value) > max_length:
        raise HostError("invalid_request", f"Field '{key}' is too long.")
    if required and not value.strip():
        raise HostError("invalid_request", f"Field '{key}' is required.")
    return value


def _has_control_chars(value: str) -> bool:
    return any(ord(char) < 32 or ord(char) == 127 for char in value)


def _clean_service(raw: str) -> str:
    service = raw.strip()
    if _has_control_chars(service):
        raise HostError(
            "invalid_request", "Service name must not contain control characters."
        )
    return service


def _clean_url(raw: str) -> str:
    url = raw.strip()
    if not url:
        raise HostError("invalid_request", "URL is required.")
    if any(char.isspace() for char in url):
        raise HostError("invalid_request", "URL must not contain whitespace.")
    try:
        parts = urlsplit(url)
        hostname = parts.hostname
    except ValueError as exc:
        raise HostError("invalid_request", "URL is not valid.") from exc
    if parts.scheme.lower() not in ("http", "https") or not hostname:
        raise HostError(
            "invalid_request", "URL must use http:// or https://."
        )
    return url


def _service_from_url(url: str) -> str:
    hostname = urlsplit(url).hostname or ""
    service = hostname[4:] if hostname.startswith("www.") else hostname
    if not service:
        raise HostError("invalid_request", "Could not derive a service name from URL.")
    return service


def _status() -> dict:
    if not storage.vault_exists():
        return {
            "ok": True,
            "initialized": False,
            "locked": True,
            "remaining_seconds": 0,
        }
    session = storage.get_active_session()
    if session is None:
        return {
            "ok": True,
            "initialized": True,
            "locked": True,
            "remaining_seconds": 0,
        }
    key, _salt = session
    try:
        data = storage.load_vault_with_key(key)
    except (InvalidTag, ValueError, OSError):
        storage.clear_session()
        return {
            "ok": True,
            "initialized": True,
            "locked": True,
            "remaining_seconds": 0,
        }
    return {
        "ok": True,
        "initialized": True,
        "locked": False,
        "remaining_seconds": storage.session_remaining(),
        "count": len(data.get("entries", {})),
    }


def _list_entries() -> dict:
    _key, _salt, data = _require_unlocked()
    entries = data.get("entries", {})
    items = []
    for name in sorted(entries, key=lambda value: (value.lower(), value)):
        entry = entries.get(name)
        if not isinstance(entry, dict):
            continue
        items.append(
            {
                "name": name,
                "username": str(entry.get("username", "")),
                "url": str(entry.get("url", "")),
                "tags": list(entry.get("tags", [])),
                "updated_at": str(entry.get("updated_at", "")),
            }
        )
    return {"ok": True, "items": items}


def _get_entry(payload: dict) -> dict:
    _key, _salt, data = _require_unlocked()
    service = _clean_service(
        _string_field(payload, "service", max_length=MAX_SERVICE_LEN, required=True)
    )
    entry = data.get("entries", {}).get(service)
    if not isinstance(entry, dict):
        raise HostError("not_found", f"Entry '{service}' not found.")
    return {
        "ok": True,
        "entry": {
            "name": service,
            "username": str(entry.get("username", "")),
            "password": str(entry.get("password", "")),
            "url": str(entry.get("url", "")),
        },
    }


def _save_entry(payload: dict) -> dict:
    key, salt, data = _require_unlocked()
    raw_service = _string_field(
        payload, "service", default="", max_length=MAX_SERVICE_LEN
    )
    service = _clean_service(raw_service)
    username = _string_field(
        payload, "username", default="", max_length=MAX_USERNAME_LEN
    )
    password = _string_field(
        payload, "password", max_length=MAX_PASSWORD_LEN, required=True
    )
    url = _clean_url(
        _string_field(payload, "url", max_length=MAX_URL_LEN, required=True)
    )
    if not service:
        service = _service_from_url(url)
    if not service:
        raise HostError("invalid_request", "Service name is required.")
    if _has_control_chars(service):
        raise HostError(
            "invalid_request", "Service name must not contain control characters."
        )

    entries = data.setdefault("entries", {})
    existing = entries.get(service)
    now = storage.now_iso()
    if existing is not None:
        if not isinstance(existing, dict):
            raise HostError("vault_error", "Existing entry is corrupted.")
        existing_username = str(existing.get("username", ""))
        if existing_username != username:
            raise HostError(
                "conflict",
                f"Entry '{service}' already exists for another username. "
                "Choose a different service name.",
            )
        old_password = str(existing.get("password", ""))
        if old_password and old_password != password:
            history = existing.get("history", [])
            if not isinstance(history, list):
                history = []
            history.append(
                {
                    "password": old_password,
                    "replaced_at": now,
                    "strength": password_strength(old_password)["label"],
                }
            )
            existing["history"] = history[-storage.HISTORY_LIMIT :]
        existing["username"] = username
        existing["url"] = url
        existing["updated_at"] = now
        if old_password != password:
            existing["password"] = password
            existing["password_updated_at"] = now
        existing.setdefault("created_at", now)
        existing.setdefault("password_updated_at", existing.get("updated_at", now))
        action = "updated"
    else:
        entries[service] = {
            "username": username,
            "password": password,
            "url": url,
            "notes": "",
            "tags": [],
            "created_at": now,
            "updated_at": now,
            "password_updated_at": now,
            "history": [],
        }
        action = "saved"

    try:
        storage.save_vault_with_key(data, key, salt)
    except (InvalidTag, ValueError, OSError) as exc:
        raise HostError("vault_error", "Vault could not be saved.") from exc
    finally:
        # Best-effort: drop local references to the plaintext secret promptly.
        password = ""
        old_password = ""
    return {"ok": True, "action": action, "service": service}


def handle_request(request: object) -> dict:
    """Dispatch one decoded native messaging request and return a response."""
    if not isinstance(request, dict):
        return _error("invalid_request", "Request must be a JSON object.")
    command = request.get("cmd")
    if not isinstance(command, str):
        return _error("invalid_request", "Missing command.")
    try:
        if command == "status":
            return _status()
        if command == "list":
            return _list_entries()
        if command == "get":
            return _get_entry(request)
        if command == "save":
            return _save_entry(request)
        return _error("invalid_request", f"Unknown command: {command}")
    except HostError as exc:
        return _error(exc.code, exc.message)
    except Exception:  # pragma: no cover - defensive boundary for browser host
        # Never log request details or secrets from the native host.
        return _error("internal_error", "Internal error while processing request.")


def _wipe_request(request: object) -> None:
    """Best-effort clearing of plaintext secrets from a decoded request."""
    if isinstance(request, dict):
        for key in ("password",):
            if isinstance(request.get(key), str):
                request[key] = ""
        request.clear()


def _wipe_response(response: object) -> None:
    """Best-effort clearing of plaintext secrets from a response after writing."""
    if not isinstance(response, dict):
        return
    entry = response.get("entry")
    if isinstance(entry, dict) and isinstance(entry.get("password"), str):
        entry["password"] = ""
    response.clear()


def serve(stdin, stdout) -> None:
    """Process native messaging frames until EOF or a protocol failure."""
    while True:
        try:
            request = read_message(stdin)
        except ProtocolError as exc:
            try:
                write_message(stdout, _error("protocol_error", str(exc)))
            except OSError:
                pass
            return
        if request is None:
            return
        response = handle_request(request)
        try:
            write_message(stdout, response)
        except (BrokenPipeError, OSError):
            _wipe_request(request)
            _wipe_response(response)
            return
        _wipe_request(request)
        _wipe_response(response)


def _is_absolute_manifest_path(value: str) -> bool:
    if not value or value.startswith("-"):
        return False
    if not (os.path.isabs(value) or ntpath.isabs(value)):
        return False
    return ntpath.basename(value) in _ALLOWED_HOST_MANIFEST_NAMES


def validate_origin_arg(argv: list[str]) -> bool:
    """Validate the browser-supplied caller arguments.

    Only the pinned Chromium extension origin or the declared Firefox add-on ID
    (accompanied by an absolute native host manifest path) is accepted.  Calls
    with no arguments or any other origin/ID are rejected.
    """
    args = [str(arg) for arg in argv]
    if not args:
        return False

    first = args[0]
    if first.startswith(("chrome-extension://", "moz-extension://", "http://", "https://")):
        if first not in (_CHROMIUM_ORIGIN, _CHROMIUM_ORIGIN + "/"):
            return False
        return all(arg.startswith("--parent-window=") for arg in args[1:])

    # Firefox passes: <absolute manifest path> <add-on id>
    if len(args) != 2:
        return False
    manifest_path, extension_id = args
    if extension_id != FIREFOX_EXTENSION_ID:
        return False
    return _is_absolute_manifest_path(manifest_path)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not validate_origin_arg(args):
        return 1
    serve(sys.stdin.buffer, sys.stdout.buffer)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
