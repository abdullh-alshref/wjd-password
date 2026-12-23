"""Detect the project's GitHub profile URL from the git remote."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

DEFAULT_GITHUB_PROFILE = "https://github.com/abdullh-alshref"

_GITHUB_REMOTE = re.compile(
    r"^(?:(?:https?|ssh)://)?(?:[^@/\s]+@)?(?:www\.)?github\.com[:/]"
    r"(?P<owner>[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/"
    r"(?P<repo>[A-Za-z0-9._-]+?)(?:\.git)?/?$",
    re.IGNORECASE,
)


def parse_github_profile(remote_url: str | None) -> str | None:
    """Return ``https://github.com/<owner>`` for a GitHub remote URL, else None.

    Supports SSH (``git@github.com:owner/repo.git``), HTTPS, and ``ssh://`` forms.
    """
    if not remote_url:
        return None
    match = _GITHUB_REMOTE.match(remote_url.strip())
    if not match:
        return None
    return f"https://github.com/{match.group('owner')}"


def _read_remote_url(start: Path) -> str | None:
    try:
        result = subprocess.run(
            ["git", "-C", str(start), "config", "--get", "remote.origin.url"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode == 0 and result.stdout.strip():
        return result.stdout.strip()
    return None


def detect_github_profile(start: Path | None = None) -> str:
    """Detect the GitHub profile from ``origin`` remote, with a safe fallback."""
    root = Path(start) if start is not None else Path(__file__).resolve().parent
    return parse_github_profile(_read_remote_url(root)) or DEFAULT_GITHUB_PROFILE
