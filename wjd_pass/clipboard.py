"""Cross-platform clipboard helpers with auto-clear in a detached process."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys


def _is_windows() -> bool:
    return os.name == "nt"


def _is_macos() -> bool:
    return sys.platform == "darwin"


def _copy_commands() -> list[list[str]]:
    """Clipboard copy commands for the current platform (used if pyperclip fails)."""
    if _is_macos():
        return [["pbcopy"]]
    if _is_windows():
        return [["clip"]]
    return [
        ["wl-copy"],
        ["xclip", "-selection", "clipboard"],
        ["xsel", "-b", "-i"],
    ]


_CLEAR_SCRIPT = r"""
import os, subprocess, sys, time
try:
    import pyperclip
except Exception:
    pyperclip = None

secret = sys.stdin.buffer.read().decode("utf-8", errors="replace")
time.sleep(float(sys.argv[1]))

current = None
if pyperclip is not None:
    try:
        current = pyperclip.paste()
    except Exception:
        current = None

if current is None:
    if sys.platform == "darwin":
        cmds = [["pbpaste"]]
    elif os.name == "nt":
        cmds = [["powershell", "-NoProfile", "-Command", "Get-Clipboard -Raw"]]
    else:
        cmds = [
            ["wl-paste", "--no-newline"],
            ["xclip", "-selection", "clipboard", "-o"],
            ["xsel", "-b", "-o"],
        ]
    for cmd in cmds:
        try:
            current = subprocess.run(cmd, capture_output=True, text=True, timeout=2).stdout
            break
        except Exception:
            continue

def matches(value):
    if value is None:
        return False
    return value == secret or value.rstrip("\r\n") == secret

if matches(current):
    cleared = False
    if pyperclip is not None:
        try:
            pyperclip.copy("")
            cleared = True
        except Exception:
            pass
    if not cleared:
        if sys.platform == "darwin":
            cmds = [["pbcopy"]]
        elif os.name == "nt":
            cmds = [["powershell", "-NoProfile", "-Command", "Set-Clipboard -Value ''"]]
        else:
            cmds = [
                ["wl-copy"],
                ["xclip", "-selection", "clipboard"],
                ["xsel", "-b", "-i"],
            ]
        for cmd in cmds:
            try:
                subprocess.run(cmd, input="", text=True, check=True, timeout=3)
                break
            except Exception:
                continue
"""


def _detached_kwargs() -> dict:
    if _is_windows():
        flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
        return {"creationflags": flags}
    return {"start_new_session": True}


def copy_to_clipboard(secret: str) -> bool:
    """Copy text to the system clipboard. Returns True on success."""
    try:
        import pyperclip

        pyperclip.copy(secret)
        return True
    except Exception:
        pass

    for cmd in _copy_commands():
        if shutil.which(cmd[0]) is None:
            continue
        try:
            subprocess.run(cmd, input=secret, text=True, check=True, timeout=3)
            return True
        except Exception:
            continue
    return False


def schedule_clipboard_clear(secret: str, seconds: int = 20) -> bool:
    """Spawn a detached helper that clears the clipboard after ``seconds``."""
    if seconds <= 0:
        return False
    try:
        proc = subprocess.Popen(
            [sys.executable, "-c", _CLEAR_SCRIPT, str(seconds)],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            **_detached_kwargs(),
        )
        assert proc.stdin is not None
        proc.stdin.write(secret.encode("utf-8"))
        proc.stdin.close()
        return True
    except Exception:
        return False
