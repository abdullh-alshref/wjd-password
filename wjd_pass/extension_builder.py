"""Build browser-specific extension folders from the shared source.

The shared source lives in ``wjd_pass/browser_extension``.  Chromium browsers
(Chrome, Chromium, Edge, Brave) load a Manifest V3 build with a background
``service_worker`` and a pinned public ``key``.  Firefox loads a build with
``background.scripts`` (Firefox does not enable ``background.service_worker``
in Manifest V3 for unpacked extensions), a stable Gecko add-on ID, and no
Chromium-only ``key`` field.
"""

from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path

EXTENSION_DIR = Path(__file__).resolve().parent / "browser_extension"

# Stable Gecko add-on ID referenced by the Firefox native messaging host
# manifest's ``allowed_extensions`` list.
FIREFOX_EXTENSION_ID = "wjd-password@abdullh-alshref.github.io"

CHROME_BUILD_NAME = "chrome"
FIREFOX_BUILD_NAME = "firefox"


def _chrome_manifest(base: dict) -> dict:
    manifest = copy.deepcopy(base)
    manifest["background"] = {"service_worker": "background.js"}
    manifest.pop("browser_specific_settings", None)
    return manifest


def _firefox_manifest(base: dict) -> dict:
    manifest = copy.deepcopy(base)
    manifest.pop("key", None)
    manifest["background"] = {"scripts": ["compat.js", "background.js"]}
    settings = manifest.get("browser_specific_settings")
    if not isinstance(settings, dict):
        settings = {}
    gecko = settings.get("gecko")
    if not isinstance(gecko, dict):
        gecko = {}
    gecko["id"] = FIREFOX_EXTENSION_ID
    gecko.setdefault("strict_min_version", "109.0")
    settings["gecko"] = gecko
    manifest["browser_specific_settings"] = settings
    return manifest


def build_extensions(
    output_dir: Path | str,
    *,
    source_dir: Path | str = EXTENSION_DIR,
) -> dict[str, Path]:
    """Build Chromium and Firefox extension folders under ``output_dir``.

    Returns a mapping ``{"chrome": Path, "firefox": Path}``.  Existing build
    folders are replaced atomically enough for a local developer tool: the old
    folder is removed, then recreated from the shared source.
    """
    source = Path(source_dir).expanduser().resolve()
    manifest_path = source / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Extension source manifest not found: {manifest_path}")
    base = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(base, dict) or base.get("manifest_version") != 3:
        raise ValueError("Extension source must be a Manifest V3 manifest")

    output = Path(output_dir).expanduser()
    chrome_dir = output / CHROME_BUILD_NAME
    firefox_dir = output / FIREFOX_BUILD_NAME

    for target, manifest in (
        (chrome_dir, _chrome_manifest(base)),
        (firefox_dir, _firefox_manifest(base)),
    ):
        if target.exists():
            shutil.rmtree(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source, target)
        (target / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    return {
        CHROME_BUILD_NAME: chrome_dir,
        FIREFOX_BUILD_NAME: firefox_dir,
    }
