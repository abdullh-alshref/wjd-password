"""Clipboard helpers with automatic clearing in a detached child process."""

from __future__ import annotations

import shutil
import subprocess
import sys

COPY_COMMANDS = (
    ["wl-copy"],
    ["xclip", "-selection", "clipboard"],
    ["xsel", "-b", "-i"],
)

_CLEAR_SCRIPT = r"""
import subprocess, sys, time
try:
    import pyperclip
except Exception:
    pyperclip = None

secret = sys.stdin.read()
time.sleep(float(sys.argv[1]))

current = None
if pyperclip is not None:
    try:
        current = pyperclip.paste()
    except Exception:
        current = None
if current is None:
    for cmd in (["wl-paste", "--no-newline"], ["xclip", "-selection", "clipboard", "-o"], ["xsel", "-b", "-o"]):
        try:
            current = subprocess.run(cmd, capture_output=True, text=True, timeout=2).stdout
            break
        except Exception:
            continue

if current == secret:
    cleared = False
    if pyperclip is not None:
        try:
            pyperclip.copy("")
            cleared = True
        except Exception:
            pass
    if not cleared:
        for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "-b", "-i"]):
            try:
                subprocess.run(cmd, input="", text=True, check=True, timeout=2)
                break
            except Exception:
                continue
"""


def copy_to_clipboard(secret: str) -> bool:
    """Copy text to the system clipboard. Returns True on success."""
    try:
        import pyperclip

        pyperclip.copy(secret)
        return True
    except Exception:
        pass

    for cmd in COPY_COMMANDS:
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
            start_new_session=True,
            close_fds=True,
        )
        assert proc.stdin is not None
        proc.stdin.write(secret.encode("utf-8"))
        proc.stdin.close()
        return True
    except Exception:
        return False
