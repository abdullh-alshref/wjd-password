"""Install/manage the local browser-native messaging host for wjd password.

The extension exists in two builds produced from the same source:

* Chromium (Chrome, Chromium, Edge, Brave): Manifest V3 with
  ``background.service_worker`` and a pinned public ``key`` that fixes the
  extension ID.
* Firefox: Manifest V3 with ``background.scripts`` and a stable Gecko add-on ID
  in ``browser_specific_settings.gecko.id``.

Each native host manifest only allows that exact extension identity
(``allowed_origins`` for Chromium, ``allowed_extensions`` for Firefox), so
websites and other extensions cannot talk to the host.  No network sockets are
used; communication is strictly local stdio managed by the browser's native
messaging runtime.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import platform as _platform
import shlex
import sys
from pathlib import Path

from wjd_pass.extension_builder import (
    EXTENSION_DIR,
    FIREFOX_EXTENSION_ID,
    build_extensions,
)

NATIVE_HOST_NAME = "com.wjd.password"

# Public key (DER SubjectPublicKeyInfo, base64) embedded in
# browser_extension/manifest.json.  The matching private key is intentionally
# not stored in this repository; unpacked extensions only need the public key
# to derive a stable extension ID.
EXTENSION_PUBLIC_KEY = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArjfV/MGCb5xHCHvrN3ldosV/"
    "gwtEshwfSbUoQ9LrmnRG/bwd8UqRl3LhDD2Kace0i1n/6G3y3XCI0crcNyqXB57sHFcbL"
    "deq9abwGFjEpR7qVuIHGv8jZf8H2scuY14HV3alr87WkyNquffxI/5+H0xzaf2BRRddN3"
    "ePqZhfh+mbTpvNdPs21S8iiDPTfgyhtcTwRO1WzMaOOO93aQvuYkVGO42rVf/C9WCc2Ft"
    "lruI9ASIvE+OmdxDs/MKs1uvkTiZ4OlcLWYBACsF8ONGefkvo/rR2g9gfQeStxilNgPbc"
    "4SAs71HFIXoWQwhv2g6zqKfqdo4A3837gIHA8z6E7QIDAQAB"
)

CHROMIUM_BROWSERS = ("chrome", "chromium", "edge", "brave")
BROWSERS = ("chrome", "chromium", "edge", "brave", "firefox")

_LINUX_CONFIG_DIRS = {
    "chrome": (".config", "google-chrome"),
    "chromium": (".config", "chromium"),
    "edge": (".config", "microsoft-edge"),
    "brave": (".config", "BraveSoftware", "Brave-Browser"),
    "firefox": (".mozilla",),
}

_MACOS_CONFIG_DIRS = {
    "chrome": ("Library", "Application Support", "Google", "Chrome"),
    "chromium": ("Library", "Application Support", "Chromium"),
    "edge": ("Library", "Application Support", "Microsoft Edge"),
    "brave": ("Library", "Application Support", "BraveSoftware", "Brave-Browser"),
    "firefox": ("Library", "Application Support", "Mozilla"),
}

_WINDOWS_REGISTRY_BROWSER_KEYS = {
    "chrome": r"Software\Google\Chrome",
    "chromium": r"Software\Chromium",
    "edge": r"Software\Microsoft\Edge",
    "brave": r"Software\BraveSoftware\Brave-Browser",
    "firefox": r"Software\Mozilla",
}

_WINDOWS_HOST_REGISTRY_KEYS = {
    "chrome": r"Software\Google\Chrome\NativeMessagingHosts",
    "chromium": r"Software\Chromium\NativeMessagingHosts",
    "edge": r"Software\Microsoft\Edge\NativeMessagingHosts",
    "brave": r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
    "firefox": r"Software\Mozilla\NativeMessagingHosts",
}


def extension_id_from_public_key(public_key_b64: str) -> str:
    """Derive the Chromium extension ID from a base64 DER public key."""
    der = base64.b64decode(public_key_b64, validate=True)
    digest = hashlib.sha256(der).hexdigest()[:32]
    return "".join(chr(ord("a") + int(char, 16)) for char in digest)


EXTENSION_ID = extension_id_from_public_key(EXTENSION_PUBLIC_KEY)


def _platform_name(platform: str | None) -> str:
    if platform:
        return platform
    if os.name == "nt":
        return "win32"
    return sys.platform


def _home(home: Path | str | None) -> Path:
    if home is not None:
        return Path(home).expanduser()
    return Path.home()


def _is_windows(platform: str | None = None) -> bool:
    return _platform_name(platform).startswith("win")


def _is_macos(platform: str | None = None) -> bool:
    return _platform_name(platform) == "darwin"


def _validate_browser(browser: str) -> str:
    key = str(browser).strip().lower()
    if key not in BROWSERS:
        raise ValueError(f"Unsupported browser: {browser}")
    return key


def normalize_browsers(browsers: list[str] | tuple[str, ...] | str | None) -> list[str] | None:
    """Expand ``all`` and deduplicate browser names while preserving order."""
    if browsers is None:
        return None
    raw = [browsers] if isinstance(browsers, str) else list(browsers)
    selected: list[str] = []
    for item in raw:
        key = str(item).strip().lower()
        if key == "all":
            for browser in BROWSERS:
                if browser not in selected:
                    selected.append(browser)
            continue
        browser = _validate_browser(key)
        if browser not in selected:
            selected.append(browser)
    return selected


def _native_hosts_subdir(browser: str, platform: str | None = None) -> str:
    if browser == "firefox":
        return "NativeMessagingHosts" if _is_macos(platform) else "native-messaging-hosts"
    return "NativeMessagingHosts"


def _browser_config_root(
    browser: str,
    *,
    home: Path | str | None = None,
    platform: str | None = None,
) -> Path:
    browser = _validate_browser(browser)
    base = _home(home)
    plat = _platform_name(platform)
    if plat.startswith("win"):
        return base / ".wjd_pass" / "native_host"
    if plat == "darwin":
        return base.joinpath(*_MACOS_CONFIG_DIRS[browser])
    return base.joinpath(*_LINUX_CONFIG_DIRS[browser])


def _manifest_filename(browser: str, platform: str | None = None) -> str:
    if _is_windows(platform) and browser == "firefox":
        # Chromium uses one shared manifest on Windows; Firefox needs a
        # separate manifest because it uses allowed_extensions.
        return f"{NATIVE_HOST_NAME}.firefox.json"
    return f"{NATIVE_HOST_NAME}.json"


def manifest_path(
    browser: str,
    *,
    home: Path | str | None = None,
    platform: str | None = None,
) -> Path:
    """Return where the native host manifest lives for a browser."""
    browser = _validate_browser(browser)
    root = _browser_config_root(browser, home=home, platform=platform)
    filename = _manifest_filename(browser, platform)
    if _is_windows(platform):
        return root / filename
    return root / _native_hosts_subdir(browser, platform) / filename


def host_dir(home: Path | str | None = None) -> Path:
    return _home(home) / ".wjd_pass" / "native_host"


def extension_build_dir(
    home: Path | str | None = None, platform: str | None = None
) -> Path:
    """Directory containing the built ``chrome`` and ``firefox`` extension folders."""
    if _is_windows(platform):
        # Keep built files alongside the launcher under the profile directory.
        return _home(home) / ".wjd_pass" / "extension"
    return _home(home) / ".wjd_pass" / "extension"


def launcher_path(
    *, home: Path | str | None = None, platform: str | None = None
) -> Path:
    name = "run_host.bat" if _is_windows(platform) else "run_host.sh"
    return host_dir(home) / name


def _ensure_private_dir(path: Path, mode: int = 0o700) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _write_file(path: Path, content: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="")
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _package_root() -> str:
    return str(Path(__file__).resolve().parent.parent)


def create_launcher(
    *,
    home: Path | str | None = None,
    platform: str | None = None,
    python_executable: str | None = None,
) -> Path:
    """Create an absolute-path launcher used by the browser's native host."""
    target = launcher_path(home=home, platform=platform)
    _ensure_private_dir(target.parent)
    python = python_executable or sys.executable
    root = _package_root()
    if _is_windows(platform):
        content = (
            "@echo off\r\n"
            "setlocal\r\n"
            f'set "PYTHONPATH={root};%PYTHONPATH%"\r\n'
            f'"{python}" -m wjd_pass.native_host %*\r\n'
        )
        _write_file(target, content, 0o700)
    else:
        content = (
            "#!/bin/sh\n"
            "# Generated by wjd browser install\n"
            f"PYTHONPATH={shlex.quote(root)}\"${{PYTHONPATH:+:$PYTHONPATH}}\"\n"
            "export PYTHONPATH\n"
            f"exec {shlex.quote(python)} -m wjd_pass.native_host \"$@\"\n"
        )
        _write_file(target, content, 0o700)
    return target


def manifest_payload(
    launcher: Path,
    browser: str = "chrome",
    extension_id: str | None = None,
) -> dict:
    """Return a native messaging host manifest for a browser family."""
    browser = _validate_browser(browser)
    payload = {
        "name": NATIVE_HOST_NAME,
        "description": "wjd password local native messaging host",
        "path": str(launcher),
        "type": "stdio",
    }
    if browser == "firefox":
        payload["allowed_extensions"] = [
            extension_id or FIREFOX_EXTENSION_ID
        ]
    else:
        payload["allowed_origins"] = [
            f"chrome-extension://{extension_id or EXTENSION_ID}/"
        ]
    return payload


def _write_manifest(
    path: Path,
    launcher: Path,
    browser: str = "chrome",
    extension_id: str | None = None,
) -> None:
    payload = manifest_payload(launcher, browser, extension_id)
    _write_file(path, json.dumps(payload, indent=2) + "\n", 0o600)


def _browser_config_exists(
    browser: str, *, home: Path | str | None = None, platform: str | None = None
) -> bool:
    browser = _validate_browser(browser)
    plat = _platform_name(platform)
    if plat.startswith("win"):
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, _WINDOWS_REGISTRY_BROWSER_KEYS[browser]
            ):
                return True
        except Exception:
            return False
    return _browser_config_root(browser, home=home, platform=platform).is_dir()


def detect_browsers(
    *, home: Path | str | None = None, platform: str | None = None
) -> list[str]:
    """Return installed/detected browsers, defaulting to chrome."""
    detected = [
        browser
        for browser in BROWSERS
        if _browser_config_exists(browser, home=home, platform=platform)
    ]
    return detected or ["chrome"]


def _register_windows_browser(browser: str, manifest: Path) -> None:
    import winreg

    subkey = f"{_WINDOWS_HOST_REGISTRY_KEYS[browser]}\\{NATIVE_HOST_NAME}"
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, subkey) as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, str(manifest))


def _unregister_windows_browser(browser: str) -> bool:
    try:
        import winreg
    except ImportError:
        return False
    subkey = f"{_WINDOWS_HOST_REGISTRY_KEYS[browser]}\\{NATIVE_HOST_NAME}"
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, subkey)
        return True
    except OSError:
        return False


def _windows_registry_points_to(browser: str, manifest: Path) -> bool:
    try:
        import winreg

        subkey = f"{_WINDOWS_HOST_REGISTRY_KEYS[browser]}\\{NATIVE_HOST_NAME}"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey) as key:
            value, _ = winreg.QueryValueEx(key, "")
            return str(value) == str(manifest)
    except Exception:
        return False


def _manifest_is_current(path: Path, launcher: Path, browser: str = "chrome") -> bool:
    if not path.is_file():
        return False
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return False
    if not (
        isinstance(payload, dict)
        and payload.get("name") == NATIVE_HOST_NAME
        and payload.get("type") == "stdio"
        and payload.get("path") == str(launcher)
    ):
        return False
    if browser == "firefox":
        return (
            payload.get("allowed_extensions") == [FIREFOX_EXTENSION_ID]
            and "allowed_origins" not in payload
        )
    return (
        payload.get("allowed_origins") == [f"chrome-extension://{EXTENSION_ID}/"]
        and "allowed_extensions" not in payload
    )


def _extension_dirs_for_home(home: Path | str | None = None) -> dict[str, str]:
    root = extension_build_dir(home)
    chrome_dir = root / "chrome"
    firefox_dir = root / "firefox"
    return {
        browser: str(firefox_dir if browser == "firefox" else chrome_dir)
        for browser in BROWSERS
    }


def install_native_host(
    browsers: list[str] | tuple[str, ...] | str | None = None,
    *,
    home: Path | str | None = None,
    platform: str | None = None,
    python_executable: str | None = None,
    extension_output: Path | str | None = None,
) -> dict:
    """Install the launcher, built extension folders, and browser manifests."""
    if browsers:
        selected = normalize_browsers(browsers)
        assert selected is not None
        if not selected:
            selected = detect_browsers(home=home, platform=platform)
    else:
        selected = detect_browsers(home=home, platform=platform)

    build_root = (
        Path(extension_output).expanduser()
        if extension_output is not None
        else extension_build_dir(home, platform)
    )
    built = build_extensions(build_root)
    extension_dirs = {
        browser: str(built["firefox" if browser == "firefox" else "chrome"])
        for browser in BROWSERS
    }

    launcher = create_launcher(
        home=home, platform=platform, python_executable=python_executable
    )
    manifests: dict[str, str] = {}
    if _is_windows(platform):
        chromium_selected = [b for b in selected if b in CHROMIUM_BROWSERS]
        if chromium_selected:
            shared_chromium = manifest_path(
                "chrome", home=home, platform=platform
            )
            _write_manifest(shared_chromium, launcher, browser="chrome")
            try:
                for browser in chromium_selected:
                    _register_windows_browser(browser, shared_chromium)
                    manifests[browser] = str(shared_chromium)
            except ImportError as exc:
                raise RuntimeError(
                    "Windows registry support is required to install the native host."
                ) from exc
        if "firefox" in selected:
            firefox_manifest = manifest_path(
                "firefox", home=home, platform=platform
            )
            _write_manifest(firefox_manifest, launcher, browser="firefox")
            try:
                _register_windows_browser("firefox", firefox_manifest)
            except ImportError as exc:
                raise RuntimeError(
                    "Windows registry support is required to install the native host."
                ) from exc
            manifests["firefox"] = str(firefox_manifest)
    else:
        for browser in selected:
            target = manifest_path(browser, home=home, platform=platform)
            _write_manifest(target, launcher, browser=browser)
            manifests[browser] = str(target)

    return {
        "name": NATIVE_HOST_NAME,
        "extension_id": EXTENSION_ID,
        "firefox_extension_id": FIREFOX_EXTENSION_ID,
        "extension_dir": extension_dirs["chrome"],
        "extension_dirs": extension_dirs,
        "launcher": str(launcher),
        "manifests": manifests,
        "browsers": selected,
    }


def uninstall_native_host(
    browsers: list[str] | tuple[str, ...] | str | None = None,
    *,
    home: Path | str | None = None,
    platform: str | None = None,
) -> list[str]:
    """Remove native host manifests, Windows registry entries, and launcher."""
    normalized = normalize_browsers(browsers)
    selected = normalized if normalized else list(BROWSERS)

    removed: list[str] = []
    remaining: list[str] = []
    if _is_windows(platform):
        for browser in selected:
            if _unregister_windows_browser(browser):
                removed.append(f"registry:{browser}")
        remaining = [
            browser
            for browser in BROWSERS
            if browser not in selected
            and _windows_registry_points_to(
                browser, manifest_path(browser, home=home, platform=platform)
            )
        ]
        remaining_manifests = {
            manifest_path(browser, home=home, platform=platform)
            for browser in remaining
        }
        candidate_manifests = {
            manifest_path(browser, home=home, platform=platform)
            for browser in BROWSERS
            if browser in selected or browser == "firefox"
        }
        # The shared Chromium manifest is only shared by Chromium browsers.
        for manifest in sorted(candidate_manifests, key=str):
            if manifest in remaining_manifests:
                continue
            if manifest.exists():
                manifest.unlink()
                removed.append(str(manifest))
    else:
        for browser in selected:
            target = manifest_path(browser, home=home, platform=platform)
            if target.exists():
                target.unlink()
                removed.append(str(target))
            parent = target.parent
            try:
                if parent.is_dir() and not any(parent.iterdir()):
                    parent.rmdir()
            except OSError:
                pass
        remaining = [
            browser
            for browser in BROWSERS
            if browser not in selected
            and manifest_path(browser, home=home, platform=platform).exists()
        ]

    launcher = launcher_path(home=home, platform=platform)
    if launcher.exists() and not remaining:
        launcher.unlink()
        removed.append(str(launcher))
    directory = launcher.parent
    try:
        if directory.is_dir() and not any(directory.iterdir()):
            directory.rmdir()
    except OSError:
        pass
    return removed


def status_native_host(
    browsers: list[str] | tuple[str, ...] | str | None = None,
    *,
    home: Path | str | None = None,
    platform: str | None = None,
) -> dict:
    """Report native host installation state per browser."""
    normalized = normalize_browsers(browsers)
    selected = normalized if normalized else list(BROWSERS)
    launcher = launcher_path(home=home, platform=platform)
    extension_dirs = _extension_dirs_for_home(home)
    browser_status: dict[str, dict] = {}
    for browser in selected:
        target = manifest_path(browser, home=home, platform=platform)
        manifest_ok = _manifest_is_current(target, launcher, browser)
        if _is_windows(platform):
            installed = manifest_ok and _windows_registry_points_to(browser, target)
        else:
            installed = manifest_ok and launcher.is_file()
        browser_status[browser] = {
            "manifest": str(target),
            "installed": installed,
            "extension_dir": extension_dirs[browser],
            "extension_built": Path(extension_dirs[browser]).is_dir(),
        }
    return {
        "name": NATIVE_HOST_NAME,
        "extension_id": EXTENSION_ID,
        "firefox_extension_id": FIREFOX_EXTENSION_ID,
        "extension_dir": extension_dirs["chrome"],
        "extension_dirs": extension_dirs,
        "launcher": str(launcher),
        "launcher_exists": launcher.is_file(),
        "browsers": browser_status,
    }


def current_platform() -> str:
    """Expose the detected platform for CLI status output."""
    return _platform_name(None) or _platform.platform()
