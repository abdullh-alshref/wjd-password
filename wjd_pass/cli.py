"""Command-line interface for wjd password."""

from __future__ import annotations

import argparse
import copy
import getpass
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag

from wjd_pass import __version__
from wjd_pass.bridge import (
    BROWSERS,
    install_native_host,
    status_native_host,
    uninstall_native_host,
)
from wjd_pass.clipboard import copy_to_clipboard, schedule_clipboard_clear
from wjd_pass.extension_builder import build_extensions
from wjd_pass.crypto import (
    ARGON2_MEMORY_COST,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    MAGIC,
)
from wjd_pass.generator import (
    generate_passphrase,
    generate_password,
    password_strength,
    strength_bar,
)
from wjd_pass.remote import detect_github_profile
from wjd_pass.storage import (
    BACKUP_DIR,
    DEFAULT_VAULT_PATH,
    HISTORY_LIMIT,
    SESSION_TTL_SECONDS,
    clear_session,
    create_backup,
    create_session,
    export_vault_file,
    get_active_session,
    load_vault,
    load_vault_with_key,
    now_iso,
    save_vault,
    save_vault_with_key,
    session_remaining,
    vault_exists,
)

def _enable_windows_ansi() -> bool:
    """Enable ANSI escape processing in Windows consoles (no-op elsewhere)."""
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        enabled = False
        for handle_id in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                if kernel32.SetConsoleMode(handle, mode.value | 0x0004):
                    enabled = True
        return enabled
    except Exception:
        return False


def _color_enabled() -> bool:
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return False
    return _enable_windows_ansi()


_TTY = _color_enabled()


def _c(code: str) -> str:
    return code if _TTY else ""


C_RESET = _c("\033[0m")
C_BOLD = _c("\033[1m")
C_DIM = _c("\033[2m")
C_UNDERLINE = _c("\033[4m")
C_CYAN = _c("\033[36m")
C_BLUE = _c("\033[94m")
C_GREEN = _c("\033[32m")
C_YELLOW = _c("\033[33m")
C_RED = _c("\033[31m")

CLIPBOARD_TTL = int(os.environ.get("WJD_CLIPBOARD_TTL", "20") or "20")


def _configure_streams() -> None:
    """Use UTF-8 output so the banner renders on Windows consoles and pipes."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


class CliError(Exception):
    """A user-facing error that should exit cleanly with status 1."""


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------

def _strength_badge(info: dict) -> str:
    color = {0: C_RED, 1: C_RED, 2: C_YELLOW, 3: C_GREEN, 4: C_CYAN}.get(
        info.get("score", 0), C_RESET
    )
    return (
        f"{color}{info.get('label', 'Unknown')} {strength_bar(info.get('score', 0))}"
        f"{C_RESET} {C_DIM}{info.get('entropy_bits', 0):.0f} bits{C_RESET}"
    )


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def _fmt_time(value: str | None) -> str:
    dt = _parse_iso(value)
    if dt is None:
        return "—"
    return dt.astimezone().strftime("%Y-%m-%d %H:%M")


def _days_since(value: str | None) -> int | None:
    dt = _parse_iso(value)
    if dt is None:
        return None
    return max(0, int((datetime.now(timezone.utc) - dt).total_seconds() // 86400))


def _trunc(text: object, width: int) -> str:
    s = str(text)
    if len(s) <= width:
        return s
    return s[: max(0, width - 1)] + "…"


def _print_table(headers: list[str], rows: list[list[object]]) -> None:
    if not rows:
        return
    widths = [
        max(len(headers[i]), max(len(str(row[i])) for row in rows))
        for i in range(len(headers))
    ]
    head = "  ".join(f"{h:<{widths[i]}}" for i, h in enumerate(headers))
    print(f"{C_BOLD}{head}{C_RESET}")
    print(f"{C_DIM}{'  '.join('─' * w for w in widths)}{C_RESET}")
    for row in rows:
        print("  ".join(f"{str(row[i]):<{widths[i]}}" for i in range(len(headers))))


def _ok(message: str) -> None:
    print(f"{C_GREEN}✓{C_RESET} {message}")


def _warn(message: str) -> None:
    print(f"{C_YELLOW}!{C_RESET} {message}")


def _err(message: str) -> None:
    print(f"{C_RED}✗{C_RESET} {message}", file=sys.stderr)


def _confirm(prompt: str, default: bool = False) -> bool:
    suffix = " [Y/n]: " if default else " [y/N]: "
    try:
        answer = input(prompt + suffix).strip().lower()
    except EOFError:
        return default
    if not answer:
        return default
    return answer in ("y", "yes")


def _session_status() -> tuple[str, str]:
    if not vault_exists():
        return "NOT INITIALIZED", C_YELLOW
    remaining = session_remaining()
    if remaining > 0:
        mins, secs = divmod(remaining, 60)
        return f"UNLOCKED ({mins}m {secs:02d}s)", C_GREEN
    return "LOCKED", C_RED


# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------

def print_banner() -> None:
    status_text, status_color = _session_status()
    profile = detect_github_profile()
    width = 68
    bar = "─" * width

    def row(plain: str, colored: str | None = None) -> None:
        colored = plain if colored is None else colored
        pad = max(0, width - 1 - len(plain))
        print(f"{C_CYAN}│{C_RESET} {colored}{C_RESET}{' ' * pad}{C_CYAN}│{C_RESET}")

    def divider() -> None:
        print(f"{C_CYAN}├{bar}┤{C_RESET}")

    print(f"{C_CYAN}╭{bar}╮{C_RESET}")
    row(
        f"wjd password  v{__version__}",
        f"{C_BOLD}{C_CYAN}wjd password{C_RESET}  {C_GREEN}v{__version__}{C_RESET}",
    )
    tagline = "Local zero-knowledge password manager"
    row(tagline, f"{C_DIM}{tagline}{C_RESET}")
    row(
        f"GitHub  {profile}",
        f"{C_DIM}GitHub{C_RESET}  {C_BLUE}{C_UNDERLINE}{profile}{C_RESET}",
    )
    crypto = "Argon2id · HKDF-SHA256 · AES-256-GCM"
    row(f"Crypto  {crypto}", f"{C_DIM}Crypto{C_RESET}  {crypto}")
    row(
        f"Status  {status_text}",
        f"{C_DIM}Status{C_RESET}  {status_color}{C_BOLD}{status_text}{C_RESET}",
    )
    divider()
    commands = [
        ("init", "Create a new encrypted vault"),
        ("unlock", "Unlock a timed session"),
        ("lock", "Lock and clear the session"),
        ("status", "Show vault and session status"),
        ("add", "Add or update a credential"),
        ("get", "Show details and copy a password"),
        ("edit", "Edit metadata or rotate password"),
        ("list", "List saved accounts"),
        ("audit", "Check weak, reused, stale passwords"),
        ("backup", "Create an encrypted vault backup"),
        ("browser", "Install browser extension bridge"),
        ("rekey", "Change the master password"),
    ]
    for cmd, desc in commands:
        plain = f"{cmd:<10} {desc}"
        colored = f"{C_BOLD}{cmd:<10}{C_RESET} {C_DIM}{desc}{C_RESET}"
        row(plain, colored)
    divider()
    quick = "Quick start  wjd init → wjd add github -u user → wjd get github"
    quick_colored = (
        f"{C_DIM}Quick start{C_RESET}  wjd init {C_DIM}→{C_RESET} "
        f"wjd add github -u user {C_DIM}→{C_RESET} wjd get github"
    )
    row(quick, quick_colored)
    row("All commands  wjd --help", f"{C_DIM}All commands{C_RESET}  wjd --help")
    print(f"{C_CYAN}╰{bar}╯{C_RESET}")
    print()


# ---------------------------------------------------------------------------
# Clipboard and vault helpers
# ---------------------------------------------------------------------------

def _copy(secret: str, *, label: str = "Copied password to clipboard", quiet: bool = False) -> bool:
    if not copy_to_clipboard(secret):
        return False
    scheduled = False
    if CLIPBOARD_TTL > 0:
        scheduled = schedule_clipboard_clear(secret, CLIPBOARD_TTL)
    if not quiet:
        extra = f" {C_DIM}(clears in {CLIPBOARD_TTL}s){C_RESET}" if scheduled else ""
        print(f"{C_GREEN}✓{C_RESET} {label}{extra}")
    return True


def unlock_vault() -> tuple[str, object, bytes | None, dict]:
    """Return (mode, secret, salt, data), using an active session when available."""
    if not vault_exists():
        raise CliError("Vault not found. Run: wjd init")

    session = get_active_session()
    if session is not None:
        key, salt = session
        try:
            data = load_vault_with_key(key, DEFAULT_VAULT_PATH)
            return "key", key, salt, data
        except (InvalidTag, ValueError):
            clear_session()

    attempts = 3 if sys.stdin.isatty() else 1
    for _ in range(attempts):
        master = getpass.getpass("Master Password: ")
        try:
            data = load_vault(master, DEFAULT_VAULT_PATH)
        except InvalidTag:
            _err("Invalid master password or vault was tampered with.")
            master = ""
            continue
        except Exception:
            master = ""
            raise
        return "master", master, None, data
    raise CliError("Authentication failed.")


def save_unlocked(mode: str, secret: object, salt: bytes | None, data: dict) -> None:
    if mode == "key" and isinstance(secret, bytes) and salt is not None:
        save_vault_with_key(data, secret, salt)
    elif isinstance(secret, str):
        save_vault(data, secret)
    else:
        raise CliError("Invalid session state. Run: wjd lock")


def _ask_new_master(prompt: str = "New Master Password: ") -> str:
    first = getpass.getpass(prompt)
    second = getpass.getpass("Confirm Master Password: ")
    if first != second:
        first = ""
        second = ""
        raise CliError("Passwords do not match.")
    second = ""
    if len(first) < 12:
        first = ""
        raise CliError("Master password must be at least 12 characters.")
    info = password_strength(first)
    if info["score"] < 2:
        first = ""
        raise CliError(
            f"Master password is too weak ({info['label']}). "
            "Use a longer mixed password or passphrase."
        )
    print(f"  {C_DIM}Master strength:{C_RESET} {_strength_badge(info)}")
    return first


# ---------------------------------------------------------------------------
# Option helpers
# ---------------------------------------------------------------------------

def _add_tag_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-t", "--tag", action="append", default=None, metavar="TAG",
        help="Tag entry (repeatable)",
    )
    parser.add_argument(
        "--tags", default=None, metavar="TAG1,TAG2",
        help="Comma-separated list of tags",
    )


def _add_gen_options(parser: argparse.ArgumentParser, length_default: int = 24) -> None:
    parser.add_argument(
        "-l", "--length", type=int, default=length_default,
        help=f"Password length (default: {length_default})",
    )
    parser.add_argument("--no-symbols", action="store_true", help="Exclude symbols")
    parser.add_argument("--no-digits", action="store_true", help="Exclude digits")
    parser.add_argument("--no-upper", action="store_true", help="Exclude uppercase letters")
    parser.add_argument("--no-lower", action="store_true", help="Exclude lowercase letters")
    parser.add_argument(
        "--avoid-ambiguous", action="store_true",
        help="Avoid ambiguous characters such as O/0, l/1, I",
    )
    parser.add_argument("--passphrase", action="store_true", help="Generate a word passphrase")
    parser.add_argument("--words", type=int, default=5, help="Words in passphrase (default: 5)")
    parser.add_argument("--separator", default="-", help="Passphrase word separator (default: -)")
    parser.add_argument("--capitalize", action="store_true", help="Capitalize passphrase words")


def _collect_tags(args: argparse.Namespace) -> list[str]:
    tags: list[str] = []
    if getattr(args, "tag", None):
        tags.extend(args.tag)
    if getattr(args, "tags", None):
        tags.extend(args.tags.split(","))
    return sorted({t.strip() for t in tags if t and t.strip()})


def _has_tag_args(args: argparse.Namespace) -> bool:
    return bool(
        getattr(args, "tag", None)
        or getattr(args, "tags", None)
        or getattr(args, "clear_tags", False)
    )


def _generate_from_args(args: argparse.Namespace) -> str:
    if getattr(args, "passphrase", False):
        return generate_passphrase(
            getattr(args, "words", 5) or 5,
            getattr(args, "separator", "-") or "-",
            getattr(args, "capitalize", False),
        )
    return generate_password(
        getattr(args, "length", 24) or 24,
        use_lower=not getattr(args, "no_lower", False),
        use_upper=not getattr(args, "no_upper", False),
        use_digits=not getattr(args, "no_digits", False),
        use_symbols=not getattr(args, "no_symbols", False),
        avoid_ambiguous=getattr(args, "avoid_ambiguous", False),
    )


def _entry_public(name: str, entry: dict) -> dict:
    info = password_strength(entry.get("password", ""))
    return {
        "name": name,
        "username": entry.get("username", ""),
        "url": entry.get("url", ""),
        "notes": entry.get("notes", ""),
        "tags": list(entry.get("tags", [])),
        "created_at": entry.get("created_at", ""),
        "updated_at": entry.get("updated_at", ""),
        "password_updated_at": entry.get("password_updated_at", ""),
        "strength": {
            "score": info["score"],
            "label": info["label"],
            "entropy_bits": info["entropy_bits"],
        },
    }


def _sort_entries(items: list[tuple[str, dict]], sort_key: str, reverse: bool) -> list[str]:
    def key(pair: tuple[str, dict]):
        name, entry = pair
        if sort_key == "updated":
            return (entry.get("updated_at", ""), name.lower())
        if sort_key == "created":
            return (entry.get("created_at", ""), name.lower())
        if sort_key == "strength":
            info = password_strength(entry.get("password", ""))
            return (info["score"], name.lower())
        return (name.lower(),)

    return [name for name, _ in sorted(items, key=key, reverse=reverse)]


def _render_entries(
    names: list[str],
    entries: dict,
    *,
    verbose: bool = False,
    as_json: bool = False,
    title: str = "Saved accounts",
) -> None:
    if as_json:
        print(json.dumps([_entry_public(n, entries[n]) for n in names], indent=2, ensure_ascii=False))
        return
    if not names:
        print(f"{C_DIM}No entries found.{C_RESET}")
        return
    print(f"{C_BOLD}{title} ({len(names)}):{C_RESET}")
    headers = ["NAME", "USERNAME", "STRENGTH", "TAGS", "UPDATED"]
    rows: list[list[object]] = []
    for name in names:
        entry = entries[name]
        info = password_strength(entry.get("password", ""))
        row: list[object] = [
            _trunc(name, 28),
            _trunc(entry.get("username", "") or "—", 24),
            info["label"],
            _trunc(", ".join(entry.get("tags", [])) or "—", 28),
            _fmt_time(entry.get("updated_at")),
        ]
        if verbose:
            if len(headers) == 5:
                headers.extend(["URL", "CREATED", "PW AGE"])
            age = _days_since(entry.get("password_updated_at") or entry.get("updated_at"))
            row.extend([
                _trunc(entry.get("url", "") or "—", 36),
                _fmt_time(entry.get("created_at")),
                f"{age}d" if age is not None else "—",
            ])
        rows.append(row)
    _print_table(headers, rows)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_init(_args: argparse.Namespace) -> int:
    if vault_exists():
        raise CliError(
            f"Vault already exists at {DEFAULT_VAULT_PATH}. Refusing to overwrite it."
        )
    master = _ask_new_master()
    try:
        save_vault({"entries": {}}, master)
    finally:
        master = ""
    _ok(f"Vault initialized at {C_DIM}{DEFAULT_VAULT_PATH}{C_RESET}")
    print(f"  {C_DIM}Tip:{C_RESET} run 'wjd backup' after adding your accounts.")
    return 0


def cmd_unlock(args: argparse.Namespace) -> int:
    if not vault_exists():
        raise CliError("Vault not found. Run: wjd init")
    master = getpass.getpass("Master Password: ")
    try:
        create_session(master, ttl_seconds=args.ttl)
    except InvalidTag:
        raise CliError("Invalid master password or vault was tampered with.")
    finally:
        master = ""
    mins, secs = divmod(args.ttl, 60)
    expiry = datetime.fromtimestamp(datetime.now().timestamp() + args.ttl).strftime("%H:%M:%S")
    _ok(f"Vault unlocked for {mins}m {secs:02d}s {C_DIM}(until {expiry}){C_RESET}")
    return 0


def cmd_lock(_args: argparse.Namespace) -> int:
    clear_session()
    _ok("Vault locked and session cleared.")
    return 0


def cmd_status(_args: argparse.Namespace) -> int:
    print(f"{C_BOLD}Vault:{C_RESET} {DEFAULT_VAULT_PATH}")
    if not vault_exists():
        _warn("Vault not initialized. Run: wjd init")
        return 0
    st = DEFAULT_VAULT_PATH.stat()
    print(f"  Size    : {st.st_size} bytes")
    print(f"  Created : {datetime.fromtimestamp(st.st_ctime).strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Modified: {datetime.fromtimestamp(st.st_mtime).strftime('%Y-%m-%d %H:%M:%S')}")
    remaining = session_remaining()
    if remaining > 0:
        mins, secs = divmod(remaining, 60)
        print(f"  Session : {C_GREEN}{C_BOLD}UNLOCKED{C_RESET} ({mins}m {secs:02d}s remaining)")
        session = get_active_session()
        if session is not None:
            try:
                data = load_vault_with_key(session[0], DEFAULT_VAULT_PATH)
                print(f"  Entries : {len(data.get('entries', {}))}")
            except Exception:
                pass
    else:
        print(f"  Session : {C_RED}{C_BOLD}LOCKED{C_RESET}")
    return 0


def cmd_add(args: argparse.Namespace) -> int:
    mode, secret, salt, data = unlock_vault()
    entries = data.setdefault("entries", {})
    existing = entries.get(args.service)

    if existing and not args.force:
        if not sys.stdin.isatty():
            raise CliError(f"Entry '{args.service}' exists. Use --force to update it.")
        if not _confirm(f"Entry '{args.service}' exists. Update it?"):
            print(f"{C_DIM}Cancelled.{C_RESET}")
            return 1

    if args.username is not None:
        username = args.username
    elif existing:
        username = existing.get("username", "")
    elif sys.stdin.isatty():
        username = input("Username: ").strip()
    else:
        username = ""

    url = args.url if args.url is not None else (existing.get("url", "") if existing else "")
    notes = args.notes if args.notes is not None else (existing.get("notes", "") if existing else "")
    tags = (
        _collect_tags(args)
        if _has_tag_args(args)
        else list(existing.get("tags", [])) if existing else []
    )

    if args.keep_password and existing:
        pw = existing.get("password", "")
        pw_changed = False
    elif args.manual:
        pw = getpass.getpass("Password: ")
        if not pw:
            raise CliError("Password cannot be empty.")
        if pw != getpass.getpass("Confirm Password: "):
            raise CliError("Passwords do not match.")
        pw_changed = True
    else:
        pw = _generate_from_args(args)
        pw_changed = True

    now = now_iso()
    if existing:
        if pw_changed and existing.get("password") and pw != existing.get("password"):
            old_info = password_strength(existing.get("password", ""))
            history = existing.setdefault("history", [])
            history.append({
                "password": existing.get("password", ""),
                "replaced_at": now,
                "strength": old_info["label"],
            })
            existing["history"] = history[-HISTORY_LIMIT:]
        existing.update({
            "username": username,
            "url": url,
            "notes": notes,
            "tags": sorted(set(tags)),
            "updated_at": now,
        })
        if pw_changed:
            existing["password"] = pw
            existing["password_updated_at"] = now
        existing.setdefault("created_at", now)
        existing.setdefault("password_updated_at", existing["updated_at"])
        action = "Updated"
    else:
        entries[args.service] = {
            "username": username,
            "password": pw,
            "url": url,
            "notes": notes,
            "tags": sorted(set(tags)),
            "created_at": now,
            "updated_at": now,
            "password_updated_at": now,
            "history": [],
        }
        action = "Saved"

    save_unlocked(mode, secret, salt, data)
    who = f" {C_DIM}({username}){C_RESET}" if username else ""
    _ok(f"{action} {C_BOLD}{args.service}{C_RESET}{who}")

    info = password_strength(pw)
    print(f"  Strength: {_strength_badge(info)}")
    if not args.no_copy:
        if not _copy(pw):
            _warn("Clipboard unavailable; here is the password:")
            print(f"  {C_BOLD}{pw}{C_RESET}")
    return 0


def cmd_get(args: argparse.Namespace) -> int:
    _, _, _, data = unlock_vault()
    entry = data.get("entries", {}).get(args.service)
    if not isinstance(entry, dict):
        raise CliError(f"Entry '{args.service}' not found.")

    if args.field:
        value = entry.get(args.field, "")
        if isinstance(value, list):
            value = ",".join(value)
        print(value)
        return 0

    info = password_strength(entry.get("password", ""))
    print(f"{C_BOLD}{args.service}{C_RESET}")
    print(f"  Username : {entry.get('username') or '—'}")
    if entry.get("url"):
        print(f"  URL      : {entry['url']}")
    if entry.get("tags"):
        print(f"  Tags     : {', '.join(entry['tags'])}")
    if entry.get("notes"):
        print(f"  Notes    : {entry['notes']}")
    print(f"  Updated  : {_fmt_time(entry.get('updated_at'))}")
    print(f"  Strength : {_strength_badge(info)}")

    if args.show:
        print(f"  Password : {C_BOLD}{entry.get('password', '')}{C_RESET}")
        if args.copy:
            _copy(entry.get("password", ""))
    else:
        if not _copy(entry.get("password", "")):
            raise CliError("Clipboard unavailable. Use --show to print the password.")
    return 0


def cmd_edit(args: argparse.Namespace) -> int:
    mode, secret, salt, data = unlock_vault()
    entries = data.get("entries", {})
    entry = entries.get(args.service)
    if not isinstance(entry, dict):
        raise CliError(f"Entry '{args.service}' not found.")

    changed = False
    if args.username is not None:
        entry["username"] = args.username
        changed = True
    if args.url is not None:
        entry["url"] = args.url
        changed = True
    if args.notes is not None:
        entry["notes"] = args.notes
        changed = True
    if args.clear_tags:
        entry["tags"] = []
        changed = True
    elif _has_tag_args(args):
        entry["tags"] = _collect_tags(args)
        changed = True

    pw_changed = False
    want_pw = args.generate or args.manual or args.passphrase
    if want_pw:
        if args.manual:
            pw = getpass.getpass("New Password: ")
            if not pw:
                raise CliError("Password cannot be empty.")
            if pw != getpass.getpass("Confirm New Password: "):
                raise CliError("Passwords do not match.")
        else:
            pw = _generate_from_args(args)
        if pw != entry.get("password"):
            now = now_iso()
            old_info = password_strength(entry.get("password", ""))
            history = entry.setdefault("history", [])
            history.append({
                "password": entry.get("password", ""),
                "replaced_at": now,
                "strength": old_info["label"],
            })
            entry["history"] = history[-HISTORY_LIMIT:]
            entry["password"] = pw
            entry["password_updated_at"] = now
            pw_changed = True
            changed = True

    if not changed:
        raise CliError(
            "Nothing to update. Use -u/--url/--notes/--tag/--clear-tags/--generate/--manual."
        )

    entry["updated_at"] = now_iso()
    save_unlocked(mode, secret, salt, data)
    _ok(f"Updated {C_BOLD}{args.service}{C_RESET}")
    if pw_changed:
        info = password_strength(entry["password"])
        print(f"  Strength: {_strength_badge(info)}")
        if not args.no_copy and not _copy(entry["password"]):
            _warn("Clipboard unavailable; here is the new password:")
            print(f"  {C_BOLD}{entry['password']}{C_RESET}")
    return 0


def cmd_rm(args: argparse.Namespace) -> int:
    mode, secret, salt, data = unlock_vault()
    entries = data.get("entries", {})
    if args.service not in entries:
        raise CliError(f"Entry '{args.service}' not found.")
    if not args.yes and not _confirm(f"Delete '{args.service}'?"):
        print(f"{C_DIM}Cancelled.{C_RESET}")
        return 1
    del entries[args.service]
    save_unlocked(mode, secret, salt, data)
    _ok(f"Removed {C_BOLD}{args.service}{C_RESET}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    _, _, _, data = unlock_vault()
    entries = data.get("entries", {})
    items = list(entries.items())
    if args.tag:
        items = [(n, e) for n, e in items if args.tag in e.get("tags", [])]
    if not items:
        if args.json:
            print("[]")
        else:
            print(f"{C_DIM}No entries saved.{C_RESET}")
        return 0
    names = _sort_entries(items, args.sort, args.reverse)
    _render_entries(
        names, entries,
        verbose=args.verbose,
        as_json=args.json,
        title="Saved accounts" if not args.tag else f"Accounts tagged '{args.tag}'",
    )
    return 0


def cmd_search(args: argparse.Namespace) -> int:
    _, _, _, data = unlock_vault()
    entries = data.get("entries", {})
    query = args.query.lower()
    matched: list[tuple[str, dict]] = []
    for name, entry in entries.items():
        haystack = " ".join([
            name,
            str(entry.get("username", "")),
            str(entry.get("url", "")),
            str(entry.get("notes", "")),
            " ".join(entry.get("tags", [])),
        ]).lower()
        if query in haystack:
            matched.append((name, entry))
    if args.json:
        print(json.dumps(
            [_entry_public(n, entries[n]) for n in sorted(n for n, _ in matched)],
            indent=2, ensure_ascii=False,
        ))
        return 0
    if not matched:
        print(f"{C_DIM}No matches for '{args.query}'.{C_RESET}")
        return 0
    names = _sort_entries(matched, "name", args.reverse)
    _render_entries(
        names, entries,
        verbose=args.verbose,
        as_json=False,
        title=f"Search results for '{args.query}'",
    )
    return 0


def cmd_tags(args: argparse.Namespace) -> int:
    _, _, _, data = unlock_vault()
    counts: dict[str, int] = {}
    for entry in data.get("entries", {}).values():
        for tag in entry.get("tags", []):
            counts[tag] = counts.get(tag, 0) + 1
    if args.json:
        print(json.dumps(dict(sorted(counts.items())), indent=2, ensure_ascii=False))
        return 0
    if not counts:
        print(f"{C_DIM}No tags in use.{C_RESET}")
        return 0
    rows = [[tag, count] for tag, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]
    _print_table(["TAG", "COUNT"], rows)
    return 0


def cmd_gen(args: argparse.Namespace) -> int:
    if args.length_pos is not None:
        args.length = args.length_pos
    if args.count < 1 or args.count > 100:
        raise CliError("--count must be between 1 and 100")

    passwords = [_generate_from_args(args) for _ in range(args.count)]
    if args.count == 1:
        pw = passwords[0]
        print(f"{C_BOLD}{pw}{C_RESET}")
        print(f"  Strength: {_strength_badge(password_strength(pw))}")
        if not args.no_copy and not _copy(pw):
            _warn("Clipboard unavailable; copy the password printed above.")
    else:
        for index, pw in enumerate(passwords, start=1):
            print(f"{index:>3}. {pw}")
        print(f"{C_DIM}Generated {args.count} passwords (not copied).{C_RESET}")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    _, _, _, data = unlock_vault()
    entries = data.get("entries", {})
    if not entries:
        if args.json:
            print(json.dumps({"entries": 0, "weak": [], "reused": [], "stale": [], "threshold_days": args.days}, indent=2))
        else:
            print(f"{C_DIM}Vault is empty. Add entries with: wjd add <service>{C_RESET}")
        return 0

    weak: list[tuple[str, dict]] = []
    reused_map: dict[str, list[str]] = {}
    stale: list[tuple[str, int]] = []
    for name, entry in entries.items():
        info = password_strength(entry.get("password", ""))
        if info["score"] <= 1:
            weak.append((name, info))
        pw = entry.get("password", "")
        if pw:
            reused_map.setdefault(pw, []).append(name)
        age = _days_since(entry.get("password_updated_at") or entry.get("updated_at"))
        if age is not None and age >= args.days:
            stale.append((name, age))
    reused = sorted([sorted(group) for group in reused_map.values() if len(group) > 1])
    weak.sort(key=lambda pair: (pair[1]["score"], pair[0].lower()))
    stale.sort(key=lambda pair: (-pair[1], pair[0].lower()))

    if args.json:
        report = {
            "entries": len(entries),
            "weak": [
                {"service": n, "score": i["score"], "label": i["label"], "entropy_bits": i["entropy_bits"]}
                for n, i in weak
            ],
            "reused": reused,
            "stale": [{"service": n, "days": d} for n, d in stale],
            "threshold_days": args.days,
        }
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    print(f"{C_BOLD}Password audit{C_RESET}")
    print(
        f"  Entries: {len(entries)}   "
        f"Weak: {C_RED if weak else C_GREEN}{len(weak)}{C_RESET}   "
        f"Reused groups: {C_RED if reused else C_GREEN}{len(reused)}{C_RESET}   "
        f"Stale (>{args.days}d): {C_YELLOW if stale else C_GREEN}{len(stale)}{C_RESET}"
    )
    issues = False
    if weak:
        issues = True
        print(f"\n{C_YELLOW}Weak passwords:{C_RESET}")
        for name, info in weak:
            print(f"  ⚠ {C_BOLD}{name}{C_RESET} — {info['label']} ({info['score']}/4)")
            if info["suggestions"]:
                print(f"    {C_DIM}→ {info['suggestions'][0]}{C_RESET}")
    if reused:
        issues = True
        print(f"\n{C_YELLOW}Reused passwords:{C_RESET}")
        for group in reused:
            print(f"  ⚠ Shared by: {', '.join(group)}")
    if stale:
        issues = True
        print(f"\n{C_YELLOW}Old passwords:{C_RESET}")
        for name, age in stale:
            print(f"  ⚠ {C_BOLD}{name}{C_RESET} — unchanged for {age} days")
    if not issues:
        print(f"\n{C_GREEN}✓ No weak, reused, or stale passwords found.{C_RESET}")
    else:
        print(f"\n{C_DIM}Rotate with: wjd edit <service> --generate{C_RESET}")
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    _, _, _, data = unlock_vault()
    entries = data.get("entries", {})
    infos = [password_strength(e.get("password", "")) for e in entries.values()]
    tags = sorted({t for e in entries.values() for t in e.get("tags", [])})
    history_count = sum(len(e.get("history", [])) for e in entries.values())
    avg_entropy = round(sum(i["entropy_bits"] for i in infos) / len(infos), 1) if infos else 0.0
    distribution = {"Very Weak": 0, "Weak": 0, "Fair": 0, "Strong": 0, "Very Strong": 0}
    for info in infos:
        distribution[info["label"]] = distribution.get(info["label"], 0) + 1
    size = DEFAULT_VAULT_PATH.stat().st_size if vault_exists() else 0

    stats = {
        "vault_path": str(DEFAULT_VAULT_PATH),
        "vault_size_bytes": size,
        "vault_created_at": data.get("created_at", ""),
        "vault_updated_at": data.get("updated_at", ""),
        "entries": len(entries),
        "tags": tags,
        "history_records": history_count,
        "average_entropy_bits": avg_entropy,
        "strength_distribution": distribution,
    }
    if args.json:
        print(json.dumps(stats, indent=2, ensure_ascii=False))
        return 0

    print(f"{C_BOLD}Vault statistics{C_RESET}")
    print(f"  Vault      : {DEFAULT_VAULT_PATH}")
    print(f"  Size       : {size / 1024:.1f} KiB ({size} bytes)")
    print(f"  Created    : {_fmt_time(data.get('created_at'))}")
    print(f"  Updated    : {_fmt_time(data.get('updated_at'))}")
    print(f"  Entries    : {len(entries)}")
    print(f"  Tags       : {len(tags)}{f' ({C_DIM}' + ', '.join(tags) + f'{C_RESET})' if tags else ''}")
    print(f"  History    : {history_count} old password record(s)")
    print(f"  Avg entropy: {avg_entropy} bits")
    print(f"  Strength   : " + "  ".join(
        f"{label} {count}" for label, count in distribution.items() if count
    ))
    return 0


def cmd_history(args: argparse.Namespace) -> int:
    mode, secret, salt, data = unlock_vault()
    entry = data.get("entries", {}).get(args.service)
    if not isinstance(entry, dict):
        raise CliError(f"Entry '{args.service}' not found.")

    if args.clear:
        entry["history"] = []
        entry["updated_at"] = now_iso()
        save_unlocked(mode, secret, salt, data)
        _ok(f"Cleared password history for {C_BOLD}{args.service}{C_RESET}")
        return 0

    current_info = password_strength(entry.get("password", ""))
    history = entry.get("history", [])
    if args.json:
        payload = {
            "service": args.service,
            "current": {
                "updated_at": entry.get("password_updated_at", ""),
                "strength": current_info["label"],
                "score": current_info["score"],
            },
            "history": [
                {
                    "replaced_at": item.get("replaced_at", ""),
                    "strength": item.get("strength", ""),
                    **({"password": item.get("password", "")} if args.show else {}),
                }
                for item in history
            ],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    print(f"{C_BOLD}{args.service}{C_RESET} — current password")
    print(
        f"  Since {_fmt_time(entry.get('password_updated_at'))}  "
        f"({_days_since(entry.get('password_updated_at')) or 0}d ago)  "
        f"Strength: {_strength_badge(current_info)}"
    )
    if not history:
        print(f"{C_DIM}  No password history stored.{C_RESET}")
        return 0
    print(f"  {C_DIM}History (oldest → newest):{C_RESET}")
    for item in history:
        if args.show:
            shown = f"{C_BOLD}{item.get('password', '')}{C_RESET}"
        else:
            shown = f"{C_DIM}hidden (use --show){C_RESET}"
        print(
            f"    • {_fmt_time(item.get('replaced_at'))}  {shown}  "
            f"{C_DIM}{item.get('strength', '')}{C_RESET}"
        )
    return 0


def cmd_rename(args: argparse.Namespace) -> int:
    new_name = args.new.strip()
    if not new_name:
        raise CliError("New service name cannot be empty.")
    if new_name == args.old:
        raise CliError("Old and new names are the same.")
    mode, secret, salt, data = unlock_vault()
    entries = data.get("entries", {})
    if args.old not in entries:
        raise CliError(f"Entry '{args.old}' not found.")
    if new_name in entries:
        raise CliError(f"Entry '{new_name}' already exists.")
    entry = entries.pop(args.old)
    entry["updated_at"] = now_iso()
    entries[new_name] = entry
    save_unlocked(mode, secret, salt, data)
    _ok(f"Renamed {C_BOLD}{args.old}{C_RESET} → {C_BOLD}{new_name}{C_RESET}")
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    if not vault_exists():
        raise CliError("Vault not found. Run: wjd init")
    backup_dir = Path(args.dir).expanduser() if args.dir else BACKUP_DIR
    target = create_backup(backup_dir=backup_dir)
    _ok(f"Encrypted backup created: {C_DIM}{target}{C_RESET} ({target.stat().st_size} bytes)")
    return 0


def cmd_backups(args: argparse.Namespace) -> int:
    if not BACKUP_DIR.exists():
        if args.json:
            print("[]")
        else:
            print(f"{C_DIM}No backups yet.{C_RESET}")
        return 0
    files = sorted(
        (p for p in BACKUP_DIR.glob("*.enc") if p.is_file()),
        key=lambda p: (p.stat().st_mtime_ns, p.name),
        reverse=True,
    )
    if args.json:
        print(json.dumps([
            {
                "name": p.name,
                "path": str(p),
                "size": p.stat().st_size,
                "modified": datetime.fromtimestamp(p.stat().st_mtime, timezone.utc).isoformat(timespec="seconds"),
            }
            for p in files
        ], indent=2))
        return 0
    if not files:
        print(f"{C_DIM}No backups in {BACKUP_DIR}.{C_RESET}")
        return 0
    rows = [
        [
            p.name,
            f"{p.stat().st_size} B",
            datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
        ]
        for p in files
    ]
    _print_table(["BACKUP", "SIZE", "CREATED"], rows)
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    if str(args.file).lower() == "latest":
        candidates = sorted(
            (p for p in BACKUP_DIR.glob("*.enc") if p.is_file()),
            key=lambda p: (p.stat().st_mtime_ns, p.name),
            reverse=True,
        ) if BACKUP_DIR.exists() else []
        if not candidates:
            raise CliError(f"No backups found in {BACKUP_DIR}")
        source = candidates[0]
    else:
        source = Path(args.file).expanduser()
    if not source.exists() or not source.is_file():
        raise CliError(f"Backup file not found: {source}")
    if source.read_bytes()[:4] != MAGIC:
        raise CliError("Not a wjd vault file.")
    password = getpass.getpass("Master password for backup: ")
    try:
        try:
            data = load_vault(password, source)
        except InvalidTag:
            raise CliError("Invalid master password for backup file.")
        except ValueError as exc:
            raise CliError(f"Backup file is corrupted: {exc}")

        note = ""
        if vault_exists():
            try:
                safety = create_backup()
                note = f" (previous vault backed up to {safety.name})"
            except Exception:
                pass
        clear_session()
        save_vault(data, password)
    finally:
        password = ""
    count = len(data.get("entries", {}))
    _ok(f"Restored {count} entries from {source.name}{note}")
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    if not vault_exists():
        raise CliError("Vault not found. Run: wjd init")
    target = export_vault_file(Path(args.file), overwrite=args.force)
    _ok(f"Encrypted vault exported to {C_DIM}{target}{C_RESET} (mode 0600)")
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    mode, secret, salt, data = unlock_vault()
    source = Path(args.file).expanduser()
    if not source.exists() or not source.is_file():
        raise CliError(f"Import file not found: {source}")
    if source.read_bytes()[:4] != MAGIC:
        raise CliError("Not a wjd vault file.")
    source_password = getpass.getpass("Master password for source vault: ")
    try:
        try:
            source_data = load_vault(source_password, source)
        except InvalidTag:
            raise CliError("Invalid master password for source vault.")
        except ValueError as exc:
            raise CliError(f"Source vault is corrupted: {exc}")
    finally:
        source_password = ""

    entries = data.setdefault("entries", {})
    added = overwritten = skipped = 0
    for name, entry in source_data.get("entries", {}).items():
        if name in entries:
            if args.overwrite:
                entries[name] = copy.deepcopy(entry)
                overwritten += 1
            else:
                skipped += 1
        else:
            entries[name] = copy.deepcopy(entry)
            added += 1
    if added or overwritten:
        save_unlocked(mode, secret, salt, data)
    _ok(f"Import complete: {added} added, {overwritten} overwritten, {skipped} skipped")
    return 0


def cmd_rekey(_args: argparse.Namespace) -> int:
    if not vault_exists():
        raise CliError("Vault not found. Run: wjd init")
    current = getpass.getpass("Current Master Password: ")
    try:
        data = load_vault(current, DEFAULT_VAULT_PATH)
    except InvalidTag:
        raise CliError("Invalid current master password.")
    finally:
        current = ""
    new_master = _ask_new_master("New Master Password: ")
    try:
        save_vault(data, new_master)
    finally:
        new_master = ""
    clear_session()
    _ok("Master password changed. Existing session cleared.")
    print(f"  {C_DIM}Unlock again with: wjd unlock{C_RESET}")
    return 0


def cmd_version(_args: argparse.Namespace) -> int:
    print(f"{C_BOLD}wjd password{C_RESET} v{__version__}")
    print(
        f"  KDF   : Argon2id (t={ARGON2_TIME_COST}, m={ARGON2_MEMORY_COST} KiB, "
        f"p={ARGON2_PARALLELISM}) + HKDF-SHA256"
    )
    print("  Cipher: AES-256-GCM (authenticated encryption)")
    print(f"  Vault : {DEFAULT_VAULT_PATH}")
    print(f"  GitHub: {detect_github_profile()}")
    return 0


def _selected_browsers(args: argparse.Namespace) -> list[str] | None:
    selected: list[str] = []
    if getattr(args, "select_all", False):
        selected.append("all")
    for browser in BROWSERS:
        if getattr(args, f"flag_{browser}", False):
            selected.append(browser)
    for browser in getattr(args, "browsers", None) or []:
        selected.append(browser)
    return selected or None


def cmd_browser_install(args: argparse.Namespace) -> int:
    result = install_native_host(browsers=_selected_browsers(args))
    _ok("Native messaging host installed")
    print(f"  Host name : {result['name']}")
    print(f"  Launcher  : {result['launcher']}")
    print(f"  Chrome/Chromium/Edge/Brave extension ID: {result['extension_id']}")
    print(f"  Firefox extension ID: {result['firefox_extension_id']}")
    print(f"  Chrome/Edge/Brave folder: {C_DIM}{result['extension_dirs']['chrome']}{C_RESET}")
    print(f"  Firefox folder           : {C_DIM}{result['extension_dirs']['firefox']}{C_RESET}")
    for browser, manifest in result["manifests"].items():
        print(f"  {browser.capitalize():<9} : {C_DIM}{manifest}{C_RESET}")
    print(f"\n  {C_BOLD}Next steps:{C_RESET}")
    print("    Chromium (Chrome/Edge/Brave):")
    print("      1. Open chrome://extensions (or edge://extensions / brave://extensions)")
    print("      2. Enable Developer mode and click 'Load unpacked'")
    print(f"         Select: {C_DIM}{result['extension_dirs']['chrome']}{C_RESET}")
    print("    Firefox:")
    print("      1. Open about:debugging#/runtime/this-firefox")
    print("      2. Click 'Load Temporary Add-on' and select manifest.json in:")
    print(f"         {C_DIM}{result['extension_dirs']['firefox']}{C_RESET}")
    print("    Then unlock the vault in a terminal: wjd unlock -t 600")
    return 0


def cmd_browser_status(args: argparse.Namespace) -> int:
    info = status_native_host(browsers=_selected_browsers(args))
    print(f"{C_BOLD}Browser bridge{C_RESET}")
    print(f"  Host name    : {info['name']}")
    print(f"  Extension ID : {info['extension_id']} (Chrome/Chromium/Edge/Brave)")
    print(f"  Firefox ID   : {info['firefox_extension_id']}")
    for kind in ("chrome", "firefox"):
        extension_dir = Path(info["extension_dirs"][kind])
        ext_state = "found" if extension_dir.is_dir() else "missing"
        label = "Chrome/Edge/Brave" if kind == "chrome" else "Firefox"
        print(f"  {label:<16} : {info['extension_dirs'][kind]} ({ext_state})")
    launcher_state = "installed" if info["launcher_exists"] else "missing"
    print(f"  Launcher     : {info['launcher']} ({launcher_state})")
    for browser, state in info["browsers"].items():
        label = f"{C_GREEN}installed{C_RESET}" if state["installed"] else f"{C_DIM}not installed{C_RESET}"
        print(f"  {browser.capitalize():<12} : {label} {C_DIM}{state['manifest']}{C_RESET}")
    vault_status, color = _session_status()
    print(f"  Vault        : {color}{vault_status}{C_RESET}")
    return 0


def cmd_browser_build(args: argparse.Namespace) -> int:
    output = Path(args.output).expanduser()
    built = build_extensions(output)
    _ok(f"Browser extensions built in {output}")
    print(f"  Chrome/Chromium/Edge/Brave: {built['chrome']}")
    print(f"  Firefox                  : {built['firefox']}")
    return 0


def cmd_browser_uninstall(args: argparse.Namespace) -> int:
    removed = uninstall_native_host(browsers=_selected_browsers(args))
    if not removed:
        print(f"{C_DIM}Nothing to remove.{C_RESET}")
        return 0
    _ok(f"Removed {len(removed)} native host file(s)/registry entry(ies).")
    for item in removed:
        print(f"  {item}")
    return 0


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

def _add_get_options(parser: argparse.ArgumentParser, *, show_default: bool = False) -> None:
    parser.add_argument("service", help="Service/account name")
    parser.add_argument(
        "--field",
        choices=["username", "password", "url", "notes", "tags"],
        help="Print a single field (script-friendly, no formatting)",
    )
    parser.add_argument(
        "--show", action="store_true", default=show_default,
        help="Print the password to the terminal instead of copying it",
    )
    parser.add_argument(
        "--copy", action="store_true",
        help="Also copy to clipboard when using --show",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wjd",
        description="wjd password — local zero-knowledge CLI password manager",
        epilog="Run without a command for the quick reference banner.",
    )
    parser.add_argument(
        "--version", action="version", version=f"wjd password v{__version__}"
    )
    sub = parser.add_subparsers(dest="cmd", metavar="COMMAND")

    p = sub.add_parser("init", help="Create a new encrypted vault")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("unlock", help="Unlock a timed session so commands skip the master prompt")
    p.add_argument(
        "-t", "--ttl", type=int, default=SESSION_TTL_SECONDS,
        help=f"Session lifetime in seconds (default: {SESSION_TTL_SECONDS})",
    )
    p.set_defaults(func=cmd_unlock)

    p = sub.add_parser("lock", help="Lock and clear the active session")
    p.set_defaults(func=cmd_lock)

    p = sub.add_parser("status", help="Show vault and session status")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("add", help="Add or update a credential entry")
    p.add_argument("service", help="Service/account name")
    p.add_argument("-u", "--username", default=None, help="Username or email")
    p.add_argument("--url", default=None, help="Website URL")
    p.add_argument("--notes", default=None, help="Free-form notes")
    _add_tag_options(p)
    _add_gen_options(p, length_default=24)
    p.add_argument("--manual", action="store_true", help="Prompt for a password instead of generating")
    p.add_argument("--keep-password", action="store_true", help="When updating, keep the existing password")
    p.add_argument("--force", action="store_true", help="Update an existing entry without confirmation")
    p.add_argument("--no-copy", action="store_true", help="Do not copy the new password to clipboard")
    p.set_defaults(func=cmd_add)

    p = sub.add_parser("get", help="Show entry details and copy its password")
    _add_get_options(p)
    p.set_defaults(func=cmd_get)

    p = sub.add_parser("show", help="Show entry details and print its password")
    _add_get_options(p, show_default=True)
    p.set_defaults(func=cmd_get)

    p = sub.add_parser("edit", aliases=["update"], help="Edit metadata or rotate an entry password")
    p.add_argument("service", help="Service/account name")
    p.add_argument("-u", "--username", default=None, help="New username")
    p.add_argument("--url", default=None, help="New URL")
    p.add_argument("--notes", default=None, help="New notes")
    _add_tag_options(p)
    p.add_argument("--clear-tags", action="store_true", help="Remove all tags")
    p.add_argument("--generate", action="store_true", help="Generate and set a new password")
    p.add_argument("--manual", action="store_true", help="Prompt for a new password")
    _add_gen_options(p, length_default=24)
    p.add_argument("--no-copy", action="store_true", help="Do not copy the new password to clipboard")
    p.set_defaults(func=cmd_edit)

    p = sub.add_parser("rm", aliases=["remove", "delete"], help="Remove a saved entry")
    p.add_argument("service", help="Service/account name")
    p.add_argument("-y", "--yes", action="store_true", help="Skip confirmation")
    p.set_defaults(func=cmd_rm)

    p = sub.add_parser("list", aliases=["ls"], help="List saved entries with metadata")
    p.add_argument("--tag", default=None, help="Only entries with this tag")
    p.add_argument(
        "--sort", choices=["name", "updated", "created", "strength"], default="name",
        help="Sort order (default: name)",
    )
    p.add_argument("--reverse", action="store_true", help="Reverse sort order")
    p.add_argument("-v", "--verbose", action="store_true", help="Show URL, created date, and password age")
    p.add_argument("--json", action="store_true", help="Machine-readable JSON output (no passwords)")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("search", help="Search entries by name, username, URL, notes, or tags")
    p.add_argument("query", help="Search text (case-insensitive)")
    p.add_argument("-v", "--verbose", action="store_true", help="Show extra columns")
    p.add_argument("--reverse", action="store_true", help="Reverse sort order")
    p.add_argument("--json", action="store_true", help="Machine-readable JSON output (no passwords)")
    p.set_defaults(func=cmd_search)

    p = sub.add_parser("tags", help="List tags and entry counts")
    p.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    p.set_defaults(func=cmd_tags)

    p = sub.add_parser("gen", help="Generate strong password(s) and copy to clipboard")
    p.add_argument("length_pos", nargs="?", type=int, metavar="LENGTH", help="Password length")
    _add_gen_options(p, length_default=24)
    p.add_argument("-n", "--count", type=int, default=1, help="Number of passwords (default: 1)")
    p.add_argument("--no-copy", action="store_true", help="Do not copy to clipboard")
    p.set_defaults(func=cmd_gen)

    p = sub.add_parser("audit", help="Audit entries for weak, reused, and stale passwords")
    p.add_argument("--days", type=int, default=90, help="Flag passwords older than N days (default: 90)")
    p.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("stats", help="Show vault statistics and password health summary")
    p.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("history", help="Show, reveal, or clear an entry's password history")
    p.add_argument("service", help="Service/account name")
    p.add_argument("--show", action="store_true", help="Reveal old passwords")
    p.add_argument("--clear", action="store_true", help="Delete stored password history")
    p.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    p.set_defaults(func=cmd_history)

    p = sub.add_parser("rename", help="Rename a saved entry")
    p.add_argument("old", help="Current service name")
    p.add_argument("new", help="New service name")
    p.set_defaults(func=cmd_rename)

    p = sub.add_parser("backup", help="Create an encrypted timestamped backup")
    p.add_argument("--dir", default=None, help=f"Backup directory (default: {BACKUP_DIR})")
    p.set_defaults(func=cmd_backup)

    p = sub.add_parser("backups", help="List encrypted backups")
    p.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    p.set_defaults(func=cmd_backups)

    p = sub.add_parser("restore", help="Restore a vault from an encrypted backup")
    p.add_argument("file", help="Backup file path, or 'latest' for the newest backup")
    p.set_defaults(func=cmd_restore)

    p = sub.add_parser("export", help="Export an encrypted copy of the vault")
    p.add_argument("file", help="Destination file path")
    p.add_argument("--force", action="store_true", help="Overwrite destination if it exists")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("import", help="Merge entries from another encrypted vault file")
    p.add_argument("file", help="Source vault/backup file path")
    p.add_argument("--overwrite", action="store_true", help="Overwrite existing entries on name conflicts")
    p.set_defaults(func=cmd_import)

    p = sub.add_parser("browser", aliases=["bridge"], help="Install and manage the local browser extension native host")
    p.set_defaults(func=lambda _args, parser=p: (parser.print_help() or 0))
    browser_sub = p.add_subparsers(dest="browser_cmd", metavar="ACTION")

    def add_browser_options(bp: argparse.ArgumentParser, *, action_help: str) -> None:
        bp.add_argument(
            "--browser", dest="browsers", action="append",
            choices=[*BROWSERS, "all"],
            help=action_help,
        )
        bp.add_argument(
            "--all", dest="select_all", action="store_true",
            help="Select Chrome, Chromium, Edge, Brave, and Firefox",
        )
        for browser in BROWSERS:
            bp.add_argument(
                f"--{browser}", dest=f"flag_{browser}", action="store_true",
                help=f"Select {browser.capitalize()}",
            )

    bp = browser_sub.add_parser("install", help="Install the native messaging host and browser manifests")
    add_browser_options(
        bp,
        action_help=(
            "Browser to configure (repeatable; use 'all' for all browsers; "
            "default: auto-detect)"
        ),
    )
    bp.set_defaults(func=cmd_browser_install)

    bp = browser_sub.add_parser("status", help="Show browser bridge installation and vault session status")
    add_browser_options(
        bp,
        action_help="Restrict status to selected browser(s) (default: all)",
    )
    bp.set_defaults(func=cmd_browser_status)

    bp = browser_sub.add_parser("uninstall", help="Remove the native messaging host and browser manifests")
    add_browser_options(
        bp,
        action_help="Browser to remove (repeatable; default: all)",
    )
    bp.set_defaults(func=cmd_browser_uninstall)

    bp = browser_sub.add_parser(
        "build",
        help="Build separate dist/chrome and dist/firefox extension folders",
    )
    bp.add_argument(
        "--output", default="dist", metavar="DIR",
        help="Output directory (default: dist)",
    )
    bp.set_defaults(func=cmd_browser_build)

    p = sub.add_parser("rekey", help="Change the master password and re-encrypt the vault")
    p.set_defaults(func=cmd_rekey)

    p = sub.add_parser("version", help="Show version and crypto parameters")
    p.set_defaults(func=cmd_version)

    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_streams()
    parser = build_parser()
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if not raw_args:
        print_banner()
        return 0
    if raw_args[0] in ("-h", "--help"):
        print_banner()
        parser.print_help()
        return 0
    args = parser.parse_args(raw_args)
    if not getattr(args, "cmd", None):
        print_banner()
        return 0
    try:
        return int(args.func(args) or 0)
    except CliError as exc:
        _err(str(exc))
        return 1
    except InvalidTag:
        _err("Invalid master password or vault was tampered with.")
        return 1
    except (ValueError, FileNotFoundError, FileExistsError) as exc:
        _err(str(exc))
        return 1
    except KeyboardInterrupt:
        print(f"\n{C_DIM}Cancelled.{C_RESET}", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
