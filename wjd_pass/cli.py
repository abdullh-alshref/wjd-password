import argparse
import getpass
import json
import subprocess
import sys
import threading
import time
from cryptography.exceptions import InvalidTag
from wjd_pass.generator import generate_password
from wjd_pass.storage import (
    DEFAULT_SESSION_PATH,
    DEFAULT_VAULT_PATH,
    SESSION_TTL_SECONDS,
    clear_session,
    create_session,
    get_active_session,
    load_vault,
    load_vault_with_key,
    save_vault,
    save_vault_with_key,
    vault_exists,
)

# ANSI colors (enabled only on TTY)
_TTY = sys.stdout.isatty()
C_RESET = "\033[0m" if _TTY else ""
C_BOLD = "\033[1m" if _TTY else ""
C_DIM = "\033[2m" if _TTY else ""
C_CYAN = "\033[36m" if _TTY else ""
C_GREEN = "\033[32m" if _TTY else ""
C_YELLOW = "\033[33m" if _TTY else ""
C_RED = "\033[31m" if _TTY else ""


def _session_status() -> tuple[str, str]:
    if not vault_exists():
        return "NOT INITIALIZED", C_YELLOW
    if DEFAULT_SESSION_PATH.exists():
        try:
            payload = json.loads(DEFAULT_SESSION_PATH.read_text(encoding="utf-8"))
            remaining = int(float(payload["expires_at"]) - time.time())
            if remaining > 0:
                mins, secs = divmod(remaining, 60)
                return f"UNLOCKED ({mins}m {secs:02d}s)", C_GREEN
        except Exception:
            pass
    return "LOCKED", C_RED

def print_banner() -> None:
    status_text, status_color = _session_status()
    w = 54
    line = "─" * w
    author_line = "by Abdullah Shaker · github.com/abdullh-alshref"
    print(f"{C_CYAN}┌{line}┐{C_RESET}")
    print(f"{C_CYAN}│{C_RESET}  {C_BOLD}wjd password{C_RESET}  {C_DIM}v0.1.0{C_RESET}{' ' * max(0, w - 22)}{C_CYAN}│{C_RESET}")
    print(f"{C_CYAN}│{C_RESET}  {C_DIM}Argon2id · HKDF-SHA256 · AES-256-GCM{C_RESET}{' ' * max(0, w - 38)}{C_CYAN}│{C_RESET}")
    print(f"{C_CYAN}│{C_RESET}  {C_DIM}{author_line}{C_RESET}{' ' * max(0, w - 2 - len(author_line))}{C_CYAN}│{C_RESET}")
    print(f"{C_CYAN}├{line}┤{C_RESET}")
    pad = max(0, w - 10 - len(status_text))
    print(f"{C_CYAN}│{C_RESET}  Status: {status_color}{C_BOLD}{status_text}{C_RESET}{' ' * pad}{C_CYAN}│{C_RESET}")
    print(f"{C_CYAN}├{line}┤{C_RESET}")
    cmds = [
        ("init", "Create a new encrypted vault"),
        ("unlock", "Open session (default 5 min)"),
        ("lock", "Lock and clear active session"),
        ("add <name>", "Add or update an account"),
        ("get <name>", "Copy password to clipboard"),
        ("rm <name>", "Remove a saved account"),
        ("list", "List saved account names"),
        ("gen", "Generate a strong password"),
    ]
    for cmd, desc in cmds:
        row = f"  {cmd:<12} {desc}"
        print(f"{C_CYAN}│{C_RESET}{C_BOLD}  {cmd:<12}{C_RESET} {C_DIM}{desc}{C_RESET}{' ' * max(0, w - len(row))}{C_CYAN}│{C_RESET}")
    print(f"{C_CYAN}└{line}┘{C_RESET}")
    print(f"  {C_DIM}Quick start:{C_RESET} wjd init  {C_DIM}→{C_RESET}  wjd add github -u user")
    print()


def copy_and_clear(secret: str, seconds: int = 20) -> None:
    copied = False
    try:
        import pyperclip
        pyperclip.copy(secret)
        copied = True
    except Exception:
        for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "-b"]):
            try:
                subprocess.run(cmd, input=secret.encode("utf-8"), check=True)
                copied = True
                break
            except Exception:
                continue

    if not copied:
        print(f"{C_YELLOW}!{C_RESET} Clipboard unavailable (install xclip/xsel).")
        return

    print(f"{C_GREEN}✓{C_RESET} Copied to clipboard {C_DIM}(clears in {seconds}s){C_RESET}")

    def clear_later() -> None:
        try:
            import pyperclip
            if pyperclip.paste() == secret:
                pyperclip.copy("")
        except Exception:
            pass

    timer = threading.Timer(seconds, clear_later)
    timer.daemon = True
    timer.start()


def unlock_vault(path=DEFAULT_VAULT_PATH):
    if not vault_exists(path):
        print(f"{C_YELLOW}!{C_RESET} Vault not found. Run: {C_BOLD}wjd init{C_RESET}")
        sys.exit(1)

    session = get_active_session()
    if session is not None:
        key, salt = session
        try:
            data = load_vault_with_key(key, path)
            return ("key", key, salt, data)
        except InvalidTag:
            clear_session()

    master = getpass.getpass("Master Password: ")
    try:
        data = load_vault(master, path)
        return ("master", master, None, data)
    except InvalidTag:
        print(f"{C_RED}✗{C_RESET} Invalid master password or vault file tampered.")
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(prog="wjd", description="wjd password CLI")
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("init", help="Create a new encrypted vault")

    p_unlock = sub.add_parser("unlock", help="Unlock vault session for 5 minutes")
    p_unlock.add_argument("-t", "--ttl", type=int, default=SESSION_TTL_SECONDS)

    sub.add_parser("lock", help="Lock and clear active vault session")

    p_gen = sub.add_parser("gen", help="Generate and copy a strong password")
    p_gen.add_argument("-l", "--length", type=int, default=24)

    p_add = sub.add_parser("add", help="Add or update a service entry")
    p_add.add_argument("service")
    p_add.add_argument("-u", "--username", required=True)
    p_add.add_argument("-l", "--length", type=int, default=24)

    p_get = sub.add_parser("get", help="Copy service password to clipboard")
    p_get.add_argument("service")

    p_rm = sub.add_parser("rm", help="Remove a saved service entry")
    p_rm.add_argument("service")

    sub.add_parser("list", help="List saved service names")

    args = parser.parse_args()
    if not args.cmd:
        print_banner()
        return

    if args.cmd == "init":
        if vault_exists():
            print(f"{C_YELLOW}!{C_RESET} Vault already exists.")
            return
        m1 = getpass.getpass("New Master Password: ")
        m2 = getpass.getpass("Confirm Master Password: ")
        if m1 != m2 or len(m1) < 10:
            print(f"{C_RED}✗{C_RESET} Passwords must match and be at least 10 characters.")
            return
        save_vault({"entries": {}}, m1)
        print(f"{C_GREEN}✓{C_RESET} Vault initialized at {C_DIM}{DEFAULT_VAULT_PATH}{C_RESET}")

    elif args.cmd == "unlock":
        if not vault_exists():
            print(f"{C_YELLOW}!{C_RESET} Vault not found. Run: {C_BOLD}wjd init{C_RESET}")
            return
        master = getpass.getpass("Master Password: ")
        try:
            create_session(master, ttl_seconds=args.ttl)
            print(f"{C_GREEN}✓{C_RESET} Vault unlocked for {args.ttl // 60}m.")
        except InvalidTag:
            print(f"{C_RED}✗{C_RESET} Invalid master password or vault file tampered.")
            sys.exit(1)

    elif args.cmd == "lock":
        clear_session()
        print(f"{C_GREEN}✓{C_RESET} Vault locked.")

    elif args.cmd == "gen":
        pw = generate_password(args.length)
        copy_and_clear(pw)

    elif args.cmd == "add":
        mode, secret_or_key, salt, data = unlock_vault()
        choice = input("Generate password automatically? [Y/n]: ").strip().lower()
        if choice == "n":
            pw = getpass.getpass("Password: ")
        else:
            pw = generate_password(args.length)
        data.setdefault("entries", {})[args.service] = {
            "username": args.username,
            "password": pw,
        }
        if mode == "key":
            save_vault_with_key(data, secret_or_key, salt)
        else:
            save_vault(data, secret_or_key)
        print(f"{C_GREEN}✓{C_RESET} Saved {C_BOLD}{args.service}{C_RESET}.")
        copy_and_clear(pw)

    elif args.cmd == "get":
        _, _, _, data = unlock_vault()
        entry = data.get("entries", {}).get(args.service)
        if not entry:
            print(f"{C_YELLOW}!{C_RESET} Entry '{args.service}' not found.")
            return
        print(f"Username: {C_BOLD}{entry['username']}{C_RESET}")
        copy_and_clear(entry["password"])

    elif args.cmd == "rm":
        mode, secret_or_key, salt, data = unlock_vault()
        entries = data.get("entries", {})
        if args.service not in entries:
            print(f"{C_YELLOW}!{C_RESET} Entry '{args.service}' not found.")
            return
        confirm = input(f"Delete '{args.service}'? [y/N]: ").strip().lower()
        if confirm != "y":
            print(f"{C_DIM}Cancelled.{C_RESET}")
            return
        del entries[args.service]
        if mode == "key":
            save_vault_with_key(data, secret_or_key, salt)
        else:
            save_vault(data, secret_or_key)
        print(f"{C_GREEN}✓{C_RESET} Removed {C_BOLD}{args.service}{C_RESET}.")

    elif args.cmd == "list":
        _, _, _, data = unlock_vault()
        names = sorted(data.get("entries", {}).keys())
        if not names:
            print(f"{C_DIM}No entries saved.{C_RESET}")
            return
        print(f"{C_BOLD}Saved accounts ({len(names)}):{C_RESET}")
        for name in names:
            print(f"  {C_CYAN}•{C_RESET} {name}")


if __name__ == "__main__":
    main()
