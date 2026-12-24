"""Tests for the local browser extension bridge and native messaging host."""

from __future__ import annotations

import io
import json
import os
import re
import stat
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

if "wjd_pass.storage" not in sys.modules:
    _TMP = Path(tempfile.mkdtemp(prefix="wjd-browser-tests-"))
    os.environ["WJD_VAULT_PATH"] = str(_TMP / "vault.enc")
    os.environ["WJD_SESSION_PATH"] = str(_TMP / "session.json")
    os.environ["WJD_BACKUP_DIR"] = str(_TMP / "backups")

from wjd_pass import (  # noqa: E402
    bridge,
    cli,
    extension_builder,
    generator as wjd_generator,
    native_host,
    storage,
)

MASTER = "Correct-Horse-Battery-Staple-42"
REPO_ROOT = Path(__file__).resolve().parent.parent


def encode_frame(payload: object) -> bytes:
    body = json.dumps(payload).encode("utf-8")
    return struct.pack("<I", len(body)) + body


def decode_frames(data: bytes) -> list[dict]:
    frames: list[dict] = []
    offset = 0
    while offset < len(data):
        (length,) = struct.unpack_from("<I", data, offset)
        offset += 4
        frames.append(json.loads(data[offset : offset + length].decode("utf-8")))
        offset += length
    return frames


class NativeHostBase(unittest.TestCase):
    def setUp(self) -> None:
        storage.DEFAULT_SESSION_PATH.unlink(missing_ok=True)
        storage.save_vault({"entries": {}}, MASTER)

    def tearDown(self) -> None:
        storage.DEFAULT_SESSION_PATH.unlink(missing_ok=True)

    def unlock(self) -> None:
        storage.create_session(MASTER, ttl_seconds=120)

    def request(self, payload: object) -> dict:
        return native_host.handle_request(payload)


class NativeHostTests(NativeHostBase):
    def test_locked_or_missing_vault_blocks_reads_and_saves(self) -> None:
        storage.save_vault(
            {
                "entries": {
                    "github": {
                        "username": "octocat",
                        "password": "super-secret-password",
                        "url": "https://github.com/login",
                    }
                }
            },
            MASTER,
        )
        status = self.request({"cmd": "status"})
        self.assertTrue(status["ok"])
        self.assertTrue(status["initialized"])
        self.assertTrue(status["locked"])
        self.assertEqual(status["remaining_seconds"], 0)
        self.assertNotIn("count", status)

        listed = self.request({"cmd": "list"})
        self.assertFalse(listed["ok"])
        self.assertEqual(listed["code"], "locked")
        self.assertNotIn("super-secret-password", json.dumps(listed))

        fetched = self.request({"cmd": "get", "service": "github"})
        self.assertFalse(fetched["ok"])
        self.assertEqual(fetched["code"], "locked")
        self.assertNotIn("password", fetched)

        saved = self.request(
            {
                "cmd": "save",
                "service": "example.com",
                "username": "alice",
                "password": "new-secret-password",
                "url": "https://example.com/login",
            }
        )
        self.assertFalse(saved["ok"])
        self.assertEqual(saved["code"], "locked")
        data = storage.load_vault(MASTER)
        self.assertNotIn("example.com", data["entries"])

        storage.DEFAULT_VAULT_PATH.unlink()
        self.assertEqual(
            self.request({"cmd": "status"}),
            {
                "ok": True,
                "initialized": False,
                "locked": True,
                "remaining_seconds": 0,
            },
        )
        self.assertEqual(self.request({"cmd": "list"})["code"], "not_initialized")

    def test_unlocked_status_list_and_get(self) -> None:
        storage.save_vault(
            {
                "entries": {
                    "zeta": {"username": "z", "password": "zpass", "url": "https://zeta.example"},
                    "github": {
                        "username": "octocat",
                        "password": "super-secret-password",
                        "url": "https://github.com/login",
                        "tags": ["dev"],
                    },
                }
            },
            MASTER,
        )
        self.unlock()

        status = self.request({"cmd": "status"})
        self.assertTrue(status["ok"])
        self.assertTrue(status["initialized"])
        self.assertFalse(status["locked"])
        self.assertGreater(status["remaining_seconds"], 0)
        self.assertEqual(status["count"], 2)

        listed = self.request({"cmd": "list"})
        self.assertTrue(listed["ok"])
        names = [item["name"] for item in listed["items"]]
        self.assertEqual(names, ["github", "zeta"])
        self.assertEqual(listed["items"][0]["username"], "octocat")
        self.assertEqual(listed["items"][0]["url"], "https://github.com/login")
        self.assertEqual(listed["items"][0]["tags"], ["dev"])
        for item in listed["items"]:
            self.assertNotIn("password", item)
        self.assertNotIn("super-secret-password", json.dumps(listed))

        fetched = self.request({"cmd": "get", "service": "github"})
        self.assertTrue(fetched["ok"])
        self.assertEqual(fetched["entry"]["username"], "octocat")
        self.assertEqual(fetched["entry"]["password"], "super-secret-password")
        self.assertEqual(fetched["entry"]["url"], "https://github.com/login")

        missing = self.request({"cmd": "get", "service": "nope"})
        self.assertFalse(missing["ok"])
        self.assertEqual(missing["code"], "not_found")

    def test_save_new_update_history_and_conflict(self) -> None:
        self.unlock()
        first = self.request(
            {
                "cmd": "save",
                "service": "",
                "username": "alice",
                "password": "OldPass!234",
                "url": "https://www.example.com/login",
            }
        )
        self.assertTrue(first["ok"], first)
        self.assertEqual(first["action"], "saved")
        self.assertEqual(first["service"], "example.com")
        self.assertNotIn("OldPass!234", json.dumps(first))

        data = storage.load_vault(MASTER)
        entry = data["entries"]["example.com"]
        self.assertEqual(entry["username"], "alice")
        self.assertEqual(entry["password"], "OldPass!234")
        self.assertEqual(entry["url"], "https://www.example.com/login")
        self.assertEqual(entry["tags"], [])
        self.assertEqual(entry["history"], [])
        self.assertIn("created_at", entry)
        self.assertIn("password_updated_at", entry)
        created_at = entry["created_at"]

        entry["notes"] = "work account"
        entry["tags"] = ["work"]
        storage.save_vault(data, MASTER)
        self.unlock()  # direct save_vault uses a fresh salt; refresh session

        updated = self.request(
            {
                "cmd": "save",
                "service": "example.com",
                "username": "alice",
                "password": "NewPass!567",
                "url": "https://example.com/signin",
            }
        )
        self.assertTrue(updated["ok"], updated)
        self.assertEqual(updated["action"], "updated")

        data = storage.load_vault(MASTER)
        entry = data["entries"]["example.com"]
        self.assertEqual(entry["password"], "NewPass!567")
        self.assertEqual(entry["notes"], "work account")
        self.assertEqual(entry["tags"], ["work"])
        self.assertEqual(entry["created_at"], created_at)
        self.assertEqual(entry["url"], "https://example.com/signin")
        self.assertEqual(len(entry["history"]), 1)
        self.assertEqual(entry["history"][0]["password"], "OldPass!234")

        conflict = self.request(
            {
                "cmd": "save",
                "service": "example.com",
                "username": "bob",
                "password": "OtherPass!789",
                "url": "https://example.com/login",
            }
        )
        self.assertFalse(conflict["ok"])
        self.assertEqual(conflict["code"], "conflict")
        self.assertIn("another username", conflict["message"])
        self.assertEqual(
            storage.load_vault(MASTER)["entries"]["example.com"]["username"], "alice"
        )

        named = self.request(
            {
                "cmd": "save",
                "service": "  Example Work  ",
                "username": "bob",
                "password": "OtherPass!789",
                "url": "http://localhost:8080/login",
            }
        )
        self.assertTrue(named["ok"], named)
        self.assertEqual(named["service"], "Example Work")
        self.assertIn("Example Work", storage.load_vault(MASTER)["entries"])

    def test_save_validation_and_bad_requests(self) -> None:
        self.unlock()
        bad_payloads = [
            {"cmd": "save", "username": "u", "password": "", "url": "https://example.com"},
            {"cmd": "save", "username": "u", "password": "p", "url": "javascript:alert(1)"},
            {"cmd": "save", "username": "u", "password": "p", "url": "ftp://example.com"},
            {"cmd": "save", "username": "u", "password": "p", "url": "example.com"},
            {"cmd": "save", "service": "bad\nname", "password": "p", "url": "https://example.com"},
            {"cmd": "save", "username": 123, "password": "p", "url": "https://example.com"},
            {"cmd": "save", "password": 123, "url": "https://example.com"},
            {"cmd": "get", "service": ""},
            {"cmd": "get", "service": 42},
            {"cmd": "unknown"},
            "not-an-object",
            {},
        ]
        for payload in bad_payloads:
            response = self.request(payload)
            self.assertFalse(response["ok"], payload)
            self.assertEqual(response["code"], "invalid_request", payload)
        self.assertEqual(storage.load_vault(MASTER)["entries"], {})

    def test_expired_or_tampered_session_requires_unlock(self) -> None:
        self.unlock()
        payload = json.loads(storage.DEFAULT_SESSION_PATH.read_text(encoding="utf-8"))
        payload["expires_at"] = 0
        storage.DEFAULT_SESSION_PATH.write_text(json.dumps(payload), encoding="utf-8")
        response = self.request({"cmd": "list"})
        self.assertFalse(response["ok"])
        self.assertEqual(response["code"], "locked")
        self.assertFalse(storage.DEFAULT_SESSION_PATH.exists())

        # A session key that no longer decrypts the vault is cleared as well.
        self.unlock()
        storage.save_vault(
            {"entries": {"other": {"username": "u", "password": "p"}}},
            "Different-Master-Password-77!",
        )
        response = self.request({"cmd": "get", "service": "other"})
        self.assertFalse(response["ok"])
        self.assertEqual(response["code"], "locked")
        self.assertFalse(storage.DEFAULT_SESSION_PATH.exists())

    def test_protocol_framing_and_strict_origin_validation(self) -> None:
        stream = io.BytesIO()
        native_host.write_message(stream, {"ok": True, "message": "héllo"})
        raw = stream.getvalue()
        (length,) = struct.unpack_from("<I", raw, 0)
        self.assertEqual(length, len(raw) - 4)
        self.assertEqual(native_host.read_message(io.BytesIO(raw)), {"ok": True, "message": "héllo"})
        self.assertIsNone(native_host.read_message(io.BytesIO(b"")))

        with self.assertRaises(native_host.ProtocolError):
            native_host.read_message(io.BytesIO(b"\x01\x00"))
        with self.assertRaises(native_host.ProtocolError):
            native_host.read_message(io.BytesIO(struct.pack("<I", 0)))
        with self.assertRaises(native_host.ProtocolError):
            native_host.read_message(
                io.BytesIO(struct.pack("<I", native_host.MAX_MESSAGE_BYTES + 1))
            )
        with self.assertRaises(native_host.ProtocolError):
            native_host.read_message(io.BytesIO(encode_frame({})[:-1]))
        with self.assertRaises(native_host.ProtocolError):
            native_host.read_message(io.BytesIO(struct.pack("<I", 4) + b"{bad"))

        good_origin = f"chrome-extension://{bridge.EXTENSION_ID}/"
        good_origin_no_slash = f"chrome-extension://{bridge.EXTENSION_ID}"
        self.assertTrue(native_host.validate_origin_arg([good_origin]))
        self.assertTrue(native_host.validate_origin_arg([good_origin_no_slash]))
        self.assertTrue(
            native_host.validate_origin_arg([good_origin, "--parent-window=123"])
        )
        # Missing caller identity must be rejected (strict origin validation).
        self.assertFalse(native_host.validate_origin_arg([]))
        self.assertFalse(
            native_host.validate_origin_arg(["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"])
        )
        self.assertFalse(native_host.validate_origin_arg([good_origin, "not-a-flag"]))
        self.assertFalse(native_host.validate_origin_arg([good_origin, "--other-flag"]))
        self.assertFalse(native_host.validate_origin_arg([good_origin, "http://evil.test"]))
        self.assertFalse(native_host.validate_origin_arg(["moz-extension://abc/"]))
        self.assertFalse(native_host.validate_origin_arg(["https://example.com/"]))

        # Firefox passes: absolute manifest path followed by the add-on ID.
        firefox_manifest = "/home/user/.mozilla/native-messaging-hosts/com.wjd.password.json"
        self.assertTrue(
            native_host.validate_origin_arg(
                [firefox_manifest, bridge.FIREFOX_EXTENSION_ID]
            )
        )
        self.assertTrue(
            native_host.validate_origin_arg(
                [
                    r"C:\Users\me\.wjd_pass\native_host\com.wjd.password.firefox.json",
                    bridge.FIREFOX_EXTENSION_ID,
                ]
            )
        )
        self.assertFalse(
            native_host.validate_origin_arg([firefox_manifest, "wrong@example.com"])
        )
        self.assertFalse(native_host.validate_origin_arg([firefox_manifest]))
        self.assertFalse(
            native_host.validate_origin_arg(
                ["relative/com.wjd.password.json", bridge.FIREFOX_EXTENSION_ID]
            )
        )
        self.assertFalse(
            native_host.validate_origin_arg(
                ["/tmp/evil.json", bridge.FIREFOX_EXTENSION_ID]
            )
        )
        self.assertFalse(
            native_host.validate_origin_arg(
                [firefox_manifest, bridge.FIREFOX_EXTENSION_ID, "extra"]
            )
        )

    def test_serve_multiple_requests(self) -> None:
        stdin = io.BytesIO(
            encode_frame({"cmd": "status"})
            + encode_frame({"cmd": "list"})
            + encode_frame({"cmd": "bogus"})
        )
        stdout = io.BytesIO()
        native_host.serve(stdin, stdout)
        responses = decode_frames(stdout.getvalue())
        self.assertEqual(len(responses), 3)
        self.assertTrue(responses[0]["ok"])
        self.assertTrue(responses[0]["locked"])
        self.assertFalse(responses[1]["ok"])
        self.assertEqual(responses[1]["code"], "locked")
        self.assertFalse(responses[2]["ok"])
        self.assertEqual(responses[2]["code"], "invalid_request")

    def test_sensitive_request_response_fields_are_wiped(self) -> None:
        request = {"cmd": "save", "password": "sensitive-secret", "username": "u"}
        native_host._wipe_request(request)
        self.assertEqual(request, {})
        response = {"ok": True, "entry": {"password": "sensitive-secret"}}
        native_host._wipe_response(response)
        self.assertEqual(response, {})

    def test_native_host_never_logs_secrets(self) -> None:
        source = (REPO_ROOT / "wjd_pass" / "native_host.py").read_text(encoding="utf-8")
        self.assertNotIn("traceback.print_exc", source)
        self.assertNotIn("logging", source)
        self.assertNotIn("print(", source)
        self.assertNotIn("sys.stderr", source)

    def test_subprocess_entrypoint_has_clean_protocol_output(self) -> None:
        self.unlock()
        env = os.environ.copy()
        env["WJD_VAULT_PATH"] = str(storage.DEFAULT_VAULT_PATH)
        env["WJD_SESSION_PATH"] = str(storage.DEFAULT_SESSION_PATH)
        env["WJD_BACKUP_DIR"] = str(storage.BACKUP_DIR)
        origin = f"chrome-extension://{bridge.EXTENSION_ID}/"
        completed = subprocess.run(
            [sys.executable, "-m", "wjd_pass.native_host", origin],
            input=encode_frame({"cmd": "list"}),
            capture_output=True,
            env=env,
            cwd=str(REPO_ROOT),
            timeout=20,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        self.assertEqual(completed.stderr, b"")
        frames = decode_frames(completed.stdout)
        self.assertEqual(len(frames), 1)
        self.assertTrue(frames[0]["ok"], frames[0])
        self.assertEqual(frames[0]["items"], [])

        firefox_manifest = str(
            Path.home() / ".mozilla" / "native-messaging-hosts" / f"{bridge.NATIVE_HOST_NAME}.json"
        )
        firefox = subprocess.run(
            [
                sys.executable,
                "-m",
                "wjd_pass.native_host",
                firefox_manifest,
                bridge.FIREFOX_EXTENSION_ID,
            ],
            input=encode_frame({"cmd": "status"}),
            capture_output=True,
            env=env,
            cwd=str(REPO_ROOT),
            timeout=20,
        )
        self.assertEqual(firefox.returncode, 0, firefox.stderr.decode())
        frames = decode_frames(firefox.stdout)
        self.assertEqual(len(frames), 1)
        self.assertTrue(frames[0]["ok"])
        self.assertFalse(frames[0]["locked"])

        for rejected_args in (
            ["chrome-extension://wrong/"],
            [],
            [firefox_manifest, "wrong@example.com"],
        ):
            rejected = subprocess.run(
                [sys.executable, "-m", "wjd_pass.native_host", *rejected_args],
                input=encode_frame({"cmd": "status"}),
                capture_output=True,
                env=env,
                cwd=str(REPO_ROOT),
                timeout=20,
            )
            self.assertEqual(rejected.returncode, 1, rejected_args)
            self.assertEqual(rejected.stdout, b"", rejected_args)


class BrowserExtensionStaticTests(unittest.TestCase):
    def test_manifest_and_extension_id(self) -> None:
        manifest_path = bridge.EXTENSION_DIR / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["manifest_version"], 3)
        self.assertEqual(manifest["version"], "0.4.0")
        self.assertEqual(manifest["key"], bridge.EXTENSION_PUBLIC_KEY)
        self.assertEqual(
            bridge.extension_id_from_public_key(manifest["key"]),
            bridge.EXTENSION_ID,
        )
        self.assertEqual(bridge.EXTENSION_ID, "ndnoafheckiaomaloghjfafjaaaefjjj")
        self.assertIn("nativeMessaging", manifest["permissions"])
        self.assertIn("activeTab", manifest["permissions"])
        self.assertIn("scripting", manifest["permissions"])
        self.assertIn("clipboardWrite", manifest["permissions"])
        self.assertNotIn("storage", manifest["permissions"])
        self.assertNotIn("cookies", manifest["permissions"])
        self.assertNotIn("tabs", manifest["permissions"])
        self.assertEqual(manifest["background"]["service_worker"], "background.js")
        self.assertEqual(manifest["action"]["default_popup"], "popup.html")
        self.assertEqual(
            sorted(manifest["host_permissions"]),
            ["http://*/*", "https://*/*"],
        )
        content_script = manifest["content_scripts"][0]
        self.assertEqual(content_script["js"], ["compat.js", "content.js"])
        self.assertIn("https://*/*", content_script["matches"])
        self.assertIn("http://*/*", content_script["matches"])
        csp = manifest["content_security_policy"]["extension_pages"]
        self.assertIn("script-src 'self'", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertIn("connect-src 'none'", csp)
        self.assertIn("base-uri 'none'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertNotIn("unsafe-eval", csp)

    def test_chrome_and_firefox_builds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            built = extension_builder.build_extensions(tmp)
            self.assertEqual(set(built), {"chrome", "firefox"})
            self.assertEqual(built["chrome"], Path(tmp) / "chrome")
            self.assertEqual(built["firefox"], Path(tmp) / "firefox")

            chrome = json.loads((built["chrome"] / "manifest.json").read_text(encoding="utf-8"))
            firefox = json.loads((built["firefox"] / "manifest.json").read_text(encoding="utf-8"))

            self.assertEqual(chrome["background"], {"service_worker": "background.js"})
            self.assertEqual(chrome["key"], bridge.EXTENSION_PUBLIC_KEY)
            self.assertNotIn("browser_specific_settings", chrome)
            self.assertNotIn("service_worker", firefox["background"])
            self.assertEqual(
                firefox["background"],
                {"scripts": ["compat.js", "background.js"]},
            )
            self.assertNotIn("key", firefox)
            self.assertEqual(
                firefox["browser_specific_settings"]["gecko"]["id"],
                bridge.FIREFOX_EXTENSION_ID,
            )
            self.assertIn("strict_min_version", firefox["browser_specific_settings"]["gecko"])
            self.assertEqual(firefox["manifest_version"], 3)
            self.assertEqual(firefox["permissions"], chrome["permissions"])
            self.assertEqual(firefox["content_security_policy"], chrome["content_security_policy"])
            self.assertEqual(firefox["content_scripts"], chrome["content_scripts"])
            self.assertEqual(firefox["version"], chrome["version"])

            source_names = {path.name for path in bridge.EXTENSION_DIR.iterdir() if path.is_file()}
            for target in (built["chrome"], built["firefox"]):
                target_names = {path.name for path in target.iterdir() if path.is_file()}
                self.assertEqual(target_names, source_names)
                for required in (
                    "manifest.json",
                    "compat.js",
                    "generator.js",
                    "background.js",
                    "content.js",
                    "popup.html",
                    "popup.js",
                    "popup.css",
                ):
                    self.assertTrue((target / required).is_file(), required)

            # Building again replaces stale files cleanly.
            stale = built["firefox"] / "stale.txt"
            stale.write_text("old", encoding="utf-8")
            extension_builder.build_extensions(tmp)
            self.assertFalse(stale.exists())

    def test_no_browser_storage_network_or_inline_script_usage(self) -> None:
        forbidden = (
            "chrome.storage",
            "browser.storage",
            "localStorage",
            "sessionStorage",
            "indexedDB",
            "document.cookie",
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
            "EventSource",
            "innerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
            "console.",
        )
        for path in sorted(bridge.EXTENSION_DIR.iterdir()):
            if path.suffix not in {".js", ".html", ".css"}:
                continue
            text = path.read_text(encoding="utf-8")
            for token in forbidden:
                self.assertNotIn(token, text, f"{token!r} found in {path.name}")

        html = (bridge.EXTENSION_DIR / "popup.html").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE))
        self.assertIsNone(re.search(r"\sstyle\s*=", html, re.IGNORECASE))
        scripts = re.findall(r"<script([^>]*)>(.*?)</script>", html, flags=re.S | re.I)
        self.assertEqual(len(scripts), 3)
        srcs = []
        for attrs, body in scripts:
            self.assertEqual(body.strip(), "")
            match = re.search(r'src="([^"]+)"', attrs)
            self.assertIsNotNone(match, attrs)
            srcs.append(match.group(1))
        self.assertEqual(srcs, ["compat.js", "generator.js", "popup.js"])

    def test_password_generator_rules_and_ui(self) -> None:
        gen_js = (bridge.EXTENSION_DIR / "generator.js").read_text(encoding="utf-8")
        self.assertRegex(gen_js, r"const MIN_LENGTH = 12;")
        self.assertRegex(gen_js, r"const MAX_LENGTH = 64;")
        self.assertIn("getRandomValues", gen_js)
        self.assertNotIn("Math.random", gen_js)
        self.assertIn("useUpper", gen_js)
        self.assertIn("useLower", gen_js)
        self.assertIn("useDigits", gen_js)
        self.assertIn("useSymbols", gen_js)
        self.assertIn("avoidAmbiguous", gen_js)
        self.assertIn("AMBIGUOUS_CHARS", gen_js)
        self.assertIn(f'const SYMBOLS = "{wjd_generator.SYMBOLS}";', gen_js)
        self.assertIn("pools.map", gen_js)
        self.assertIn("calculateStrength", gen_js)
        self.assertIn("entropyBits", gen_js)

        popup_html = (bridge.EXTENSION_DIR / "popup.html").read_text(encoding="utf-8")
        self.assertIn('id="tab-generator"', popup_html)
        self.assertIn('id="panel-generator"', popup_html)
        self.assertRegex(popup_html, r'id="gen-length"[^>]*min="12"[^>]*max="64"')
        for checkbox_id in (
            "gen-upper",
            "gen-lower",
            "gen-digits",
            "gen-symbols",
            "gen-ambiguous",
        ):
            self.assertIn(f'id="{checkbox_id}"', popup_html)
        for control_id in (
            "gen-password",
            "gen-regenerate",
            "gen-strength",
            "gen-entropy",
            "gen-copy",
            "gen-autofill",
            "gen-save",
            "gen-service",
            "gen-username",
            "gen-url",
        ):
            self.assertIn(f'id="{control_id}"', popup_html)

        popup_js = (bridge.EXTENSION_DIR / "popup.js").read_text(encoding="utf-8")
        self.assertIn("WJDPasswordGenerator.generatePassword", popup_js)
        self.assertIn("calculateStrength", popup_js)
        self.assertIn("CLIPBOARD_CLEAR_MS", popup_js)
        self.assertIn("setTimeout", popup_js)
        self.assertIn('writeClipboard("")', popup_js)
        self.assertIn("wjdFillGenerated", popup_js)
        self.assertIn("wjdSave", popup_js)
        self.assertIn("MIN_LENGTH = 12", popup_js)
        self.assertIn("MAX_LENGTH = 64", popup_js)

    def test_extension_wiring_smoke_checks(self) -> None:
        compat = (bridge.EXTENSION_DIR / "compat.js").read_text(encoding="utf-8")
        background = (bridge.EXTENSION_DIR / "background.js").read_text(encoding="utf-8")
        content = (bridge.EXTENSION_DIR / "content.js").read_text(encoding="utf-8")
        popup_js = (bridge.EXTENSION_DIR / "popup.js").read_text(encoding="utf-8")

        self.assertIn("sendNativeMessage", compat)
        self.assertIn("sendMessage", compat)
        self.assertIn("queryTabs", compat)
        self.assertIn("isFirefox", compat)
        self.assertIn(f'const NATIVE_HOST = "{bridge.NATIVE_HOST_NAME}";', background)
        self.assertIn('cmd: "status"', background)
        self.assertIn('cmd: "list"', background)
        self.assertIn('cmd: "get"', background)
        self.assertIn('cmd: "save"', background)
        self.assertIn("wjdFillGenerated", background)
        self.assertIn("importScripts", background)
        self.assertIn("wjdScheduleClipboardClear", background)
        self.assertIn("scheduleClipboardClear", background)
        self.assertIn("wjdClearClipboard", background)
        self.assertIn("MAX_CLIPBOARD_CLEAR_MS", background)
        self.assertIn('input[type="password"]', content)
        self.assertIn("wjdAutofill", content)
        self.assertIn("wjdFillGenerated", content)
        self.assertIn("wjdSave", content)
        self.assertIn("wjdClearClipboard", content)
        self.assertIn("clearClipboardBestEffort", content)
        self.assertIn("attachShadow", content)
        self.assertIn("isSignupForm", content)
        self.assertIn("state.passwordInput.value =", content)
        self.assertIn("safeHttpUrl", popup_js)
        self.assertIn('parsed.protocol !== "http:"', popup_js)
        self.assertIn("Autofill", popup_js)
        self.assertIn("wjdAutofill", popup_js)
        self.assertIn("wjdScheduleClipboardClear", popup_js)
        popup_html = (bridge.EXTENSION_DIR / "popup.html").read_text(encoding="utf-8")
        self.assertIn('id="entries"', popup_html)
        self.assertIn('id="refresh-btn"', popup_html)


class BridgeInstallTests(unittest.TestCase):
    def test_extension_id_and_manifest_paths(self) -> None:
        key = bridge.EXTENSION_PUBLIC_KEY
        self.assertEqual(bridge.extension_id_from_public_key(key), bridge.EXTENSION_ID)
        self.assertEqual(bridge.normalize_browsers(["all"]), list(bridge.BROWSERS))
        self.assertEqual(
            bridge.normalize_browsers(["chrome", "all", "firefox"]),
            list(bridge.BROWSERS),
        )
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            linux_path = bridge.manifest_path("chrome", home=home, platform="linux")
            self.assertEqual(
                linux_path,
                home / ".config" / "google-chrome" / "NativeMessagingHosts"
                / f"{bridge.NATIVE_HOST_NAME}.json",
            )
            edge_path = bridge.manifest_path("edge", home=home, platform="linux")
            self.assertEqual(
                edge_path,
                home / ".config" / "microsoft-edge" / "NativeMessagingHosts"
                / f"{bridge.NATIVE_HOST_NAME}.json",
            )
            firefox_linux = bridge.manifest_path("firefox", home=home, platform="linux")
            self.assertEqual(
                firefox_linux,
                home / ".mozilla" / "native-messaging-hosts"
                / f"{bridge.NATIVE_HOST_NAME}.json",
            )
            mac_path = bridge.manifest_path("brave", home=home, platform="darwin")
            self.assertEqual(
                mac_path,
                home / "Library" / "Application Support" / "BraveSoftware"
                / "Brave-Browser" / "NativeMessagingHosts"
                / f"{bridge.NATIVE_HOST_NAME}.json",
            )
            firefox_mac = bridge.manifest_path("firefox", home=home, platform="darwin")
            self.assertEqual(
                firefox_mac,
                home / "Library" / "Application Support" / "Mozilla"
                / "NativeMessagingHosts" / f"{bridge.NATIVE_HOST_NAME}.json",
            )
            win_path = bridge.manifest_path("chrome", home=home, platform="win32")
            self.assertEqual(
                win_path,
                home / ".wjd_pass" / "native_host"
                / f"{bridge.NATIVE_HOST_NAME}.json",
            )
            firefox_win = bridge.manifest_path("firefox", home=home, platform="win32")
            self.assertEqual(
                firefox_win,
                home / ".wjd_pass" / "native_host"
                / f"{bridge.NATIVE_HOST_NAME}.firefox.json",
            )
            self.assertEqual(
                bridge.launcher_path(home=home, platform="win32"),
                home / ".wjd_pass" / "native_host" / "run_host.bat",
            )
            self.assertEqual(
                bridge.launcher_path(home=home, platform="linux"),
                home / ".wjd_pass" / "native_host" / "run_host.sh",
            )

        chrome_payload = bridge.manifest_payload(Path("/tmp/host"), "chrome")
        self.assertEqual(
            chrome_payload["allowed_origins"],
            [f"chrome-extension://{bridge.EXTENSION_ID}/"],
        )
        self.assertNotIn("allowed_extensions", chrome_payload)
        firefox_payload = bridge.manifest_payload(Path("/tmp/host"), "firefox")
        self.assertEqual(
            firefox_payload["allowed_extensions"], [bridge.FIREFOX_EXTENSION_ID]
        )
        self.assertNotIn("allowed_origins", firefox_payload)

    @unittest.skipIf(os.name == "nt", "POSIX launcher permissions test")
    def test_install_status_uninstall_posix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            (home / ".config" / "google-chrome").mkdir(parents=True)
            (home / ".config" / "BraveSoftware" / "Brave-Browser").mkdir(parents=True)

            result = bridge.install_native_host(
                home=home,
                platform="linux",
                python_executable="/opt/python with space/bin/python3",
            )
            self.assertEqual(sorted(result["manifests"]), ["brave", "chrome"])
            self.assertEqual(result["extension_id"], bridge.EXTENSION_ID)
            self.assertEqual(result["firefox_extension_id"], bridge.FIREFOX_EXTENSION_ID)
            chrome_dir = home / ".wjd_pass" / "extension" / "chrome"
            firefox_dir = home / ".wjd_pass" / "extension" / "firefox"
            self.assertEqual(result["extension_dir"], str(chrome_dir))
            self.assertEqual(result["extension_dirs"]["chrome"], str(chrome_dir))
            self.assertEqual(result["extension_dirs"]["edge"], str(chrome_dir))
            self.assertEqual(result["extension_dirs"]["firefox"], str(firefox_dir))
            self.assertTrue((firefox_dir / "manifest.json").is_file())
            firefox_manifest = json.loads(
                (firefox_dir / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                firefox_manifest["background"],
                {"scripts": ["compat.js", "background.js"]},
            )

            launcher = Path(result["launcher"])
            self.assertTrue(launcher.is_file())
            self.assertTrue(launcher.stat().st_mode & stat.S_IXUSR)
            launcher_text = launcher.read_text(encoding="utf-8")
            self.assertIn("wjd_pass.native_host", launcher_text)
            self.assertIn("'/opt/python with space/bin/python3'", launcher_text)
            self.assertIn("PYTHONPATH=", launcher_text)
            self.assertIn(str(REPO_ROOT), launcher_text)

            expected_origin = [f"chrome-extension://{bridge.EXTENSION_ID}/"]
            for browser, manifest_str in result["manifests"].items():
                manifest = Path(manifest_str)
                self.assertTrue(manifest.is_file(), browser)
                payload = json.loads(manifest.read_text(encoding="utf-8"))
                self.assertEqual(payload["name"], bridge.NATIVE_HOST_NAME)
                self.assertEqual(payload["type"], "stdio")
                self.assertEqual(payload["path"], str(launcher))
                self.assertEqual(payload["allowed_origins"], expected_origin)

            status = bridge.status_native_host(home=home, platform="linux")
            self.assertTrue(status["launcher_exists"])
            self.assertTrue(status["browsers"]["chrome"]["installed"])
            self.assertTrue(status["browsers"]["brave"]["installed"])
            self.assertFalse(status["browsers"]["edge"]["installed"])
            self.assertFalse(status["browsers"]["chromium"]["installed"])
            self.assertFalse(status["browsers"]["firefox"]["installed"])
            self.assertTrue(status["browsers"]["firefox"]["extension_built"])

            # Removing one browser keeps the shared launcher for the other.
            removed = bridge.uninstall_native_host(
                ["chrome"], home=home, platform="linux"
            )
            self.assertTrue(any(path.endswith(f"{bridge.NATIVE_HOST_NAME}.json") for path in removed))
            self.assertTrue(launcher.exists())
            status = bridge.status_native_host(home=home, platform="linux")
            self.assertFalse(status["browsers"]["chrome"]["installed"])
            self.assertTrue(status["browsers"]["brave"]["installed"])

            removed = bridge.uninstall_native_host(home=home, platform="linux")
            self.assertIn(str(launcher), removed)
            self.assertFalse(launcher.exists())
            self.assertFalse(
                (home / ".config" / "google-chrome" / "NativeMessagingHosts").exists()
            )
            self.assertFalse(
                (home / ".config" / "BraveSoftware" / "Brave-Browser" / "NativeMessagingHosts")
                .exists()
            )

    @unittest.skipIf(os.name == "nt", "POSIX manifest test")
    def test_install_all_browsers_including_firefox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            result = bridge.install_native_host(
                ["all"], home=home, platform="linux"
            )
            self.assertEqual(sorted(result["manifests"]), sorted(bridge.BROWSERS))
            firefox_manifest = Path(result["manifests"]["firefox"])
            self.assertEqual(
                firefox_manifest,
                home / ".mozilla" / "native-messaging-hosts"
                / f"{bridge.NATIVE_HOST_NAME}.json",
            )
            payload = json.loads(firefox_manifest.read_text(encoding="utf-8"))
            self.assertEqual(payload["name"], bridge.NATIVE_HOST_NAME)
            self.assertEqual(payload["type"], "stdio")
            self.assertEqual(payload["path"], result["launcher"])
            self.assertEqual(
                payload["allowed_extensions"], [bridge.FIREFOX_EXTENSION_ID]
            )
            self.assertNotIn("allowed_origins", payload)

            for browser in ("chrome", "chromium", "edge", "brave"):
                manifest = json.loads(
                    Path(result["manifests"][browser]).read_text(encoding="utf-8")
                )
                self.assertEqual(
                    manifest["allowed_origins"],
                    [f"chrome-extension://{bridge.EXTENSION_ID}/"],
                )
                self.assertNotIn("allowed_extensions", manifest)

            status = bridge.status_native_host(["all"], home=home, platform="linux")
            for browser in bridge.BROWSERS:
                self.assertTrue(status["browsers"][browser]["installed"], browser)

            removed = bridge.uninstall_native_host(["all"], home=home, platform="linux")
            self.assertGreaterEqual(len(removed), len(bridge.BROWSERS) + 1)
            self.assertFalse(Path(result["launcher"]).exists())
            self.assertFalse(firefox_manifest.exists())
            self.assertFalse((home / ".mozilla" / "native-messaging-hosts").exists())

            # Explicit single-browser selection only touches that browser.
            single = bridge.install_native_host(
                ["firefox"], home=home, platform="linux"
            )
            self.assertEqual(list(single["manifests"]), ["firefox"])
            self.assertTrue(Path(single["manifests"]["firefox"]).is_file())
            self.assertFalse(
                bridge.manifest_path("chrome", home=home, platform="linux").exists()
            )

    def test_windows_launcher_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            launcher = bridge.create_launcher(
                home=home,
                platform="win32",
                python_executable=r"C:\Python312\python.exe",
            )
            self.assertEqual(launcher.name, "run_host.bat")
            text = launcher.read_text(encoding="utf-8")
            self.assertIn("wjd_pass.native_host", text)
            self.assertIn(r'"C:\Python312\python.exe"', text)
            self.assertIn("PYTHONPATH=", text)
            self.assertIn("%*", text)

    def test_windows_registry_install_uninstall(self) -> None:
        fake_winreg = types.ModuleType("winreg")
        fake_winreg.HKEY_CURRENT_USER = object()
        fake_winreg.REG_SZ = 1
        values: dict[str, str] = {}

        class FakeKey:
            def __init__(self, path: str) -> None:
                self.path = path

            def __enter__(self) -> "FakeKey":
                return self

            def __exit__(self, *args: object) -> bool:
                return False

        def create_key(_root, subkey):
            values.setdefault(subkey, "")
            return FakeKey(subkey)

        def set_value(key, _name, _reserved, _type, value):
            values[key.path] = str(value)

        def open_key(_root, subkey):
            if subkey not in values:
                raise FileNotFoundError(subkey)
            return FakeKey(subkey)

        def query_value(key, _name):
            return values[key.path], fake_winreg.REG_SZ

        def delete_key(_root, subkey):
            if subkey not in values:
                raise OSError(subkey)
            del values[subkey]

        fake_winreg.CreateKey = create_key
        fake_winreg.SetValueEx = set_value
        fake_winreg.OpenKey = open_key
        fake_winreg.QueryValueEx = query_value
        fake_winreg.DeleteKey = delete_key

        with tempfile.TemporaryDirectory() as tmp, patch.dict(
            sys.modules, {"winreg": fake_winreg}
        ):
            home = Path(tmp)
            result = bridge.install_native_host(
                ["chrome", "firefox"],
                home=home,
                platform="win32",
                python_executable=r"C:\Python312\python.exe",
            )
            chromium_manifest = Path(
                home / ".wjd_pass" / "native_host" / f"{bridge.NATIVE_HOST_NAME}.json"
            )
            firefox_manifest = Path(
                home / ".wjd_pass" / "native_host"
                / f"{bridge.NATIVE_HOST_NAME}.firefox.json"
            )
            self.assertEqual(result["manifests"]["chrome"], str(chromium_manifest))
            self.assertEqual(result["manifests"]["firefox"], str(firefox_manifest))
            self.assertEqual(
                values[
                    rf"Software\Google\Chrome\NativeMessagingHosts\{bridge.NATIVE_HOST_NAME}"
                ],
                str(chromium_manifest),
            )
            self.assertEqual(
                values[
                    rf"Software\Mozilla\NativeMessagingHosts\{bridge.NATIVE_HOST_NAME}"
                ],
                str(firefox_manifest),
            )
            chromium_payload = json.loads(chromium_manifest.read_text(encoding="utf-8"))
            firefox_payload = json.loads(firefox_manifest.read_text(encoding="utf-8"))
            self.assertIn("allowed_origins", chromium_payload)
            self.assertIn("allowed_extensions", firefox_payload)

            status = bridge.status_native_host(
                ["chrome", "firefox"], home=home, platform="win32"
            )
            self.assertTrue(status["browsers"]["chrome"]["installed"])
            self.assertTrue(status["browsers"]["firefox"]["installed"])

            removed = bridge.uninstall_native_host(
                ["chrome", "firefox"], home=home, platform="win32"
            )
            self.assertIn("registry:chrome", removed)
            self.assertIn("registry:firefox", removed)
            self.assertFalse(chromium_manifest.exists())
            self.assertFalse(firefox_manifest.exists())
            self.assertFalse(result["launcher_exists"] if "launcher_exists" in result else False)
            self.assertFalse(Path(result["launcher"]).exists())
            self.assertEqual(values, {})

    @unittest.skipIf(os.name == "nt", "POSIX HOME-based CLI test")
    def test_cli_browser_commands_use_home(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            (home / ".config" / "google-chrome").mkdir(parents=True)
            with patch.dict(os.environ, {"HOME": str(home)}):
                out = io.StringIO()
                with redirect_stdout(out), redirect_stderr(io.StringIO()):
                    code = cli.main(["browser", "install"])
                self.assertEqual(code, 0)
                text = out.getvalue()
                self.assertIn("Native messaging host installed", text)
                self.assertIn(bridge.EXTENSION_ID, text)
                self.assertIn(bridge.FIREFOX_EXTENSION_ID, text)
                manifest = (
                    home / ".config" / "google-chrome" / "NativeMessagingHosts"
                    / f"{bridge.NATIVE_HOST_NAME}.json"
                )
                self.assertTrue(manifest.is_file())
                self.assertTrue(
                    (home / ".wjd_pass" / "extension" / "chrome" / "manifest.json").is_file()
                )
                self.assertTrue(
                    (home / ".wjd_pass" / "extension" / "firefox" / "manifest.json").is_file()
                )

                out = io.StringIO()
                with redirect_stdout(out), redirect_stderr(io.StringIO()):
                    code = cli.main(["browser", "status"])
                self.assertEqual(code, 0)
                status_text = out.getvalue()
                self.assertIn("Browser bridge", status_text)
                self.assertIn("installed", status_text)
                self.assertIn(bridge.EXTENSION_ID, status_text)

                out = io.StringIO()
                with redirect_stdout(out), redirect_stderr(io.StringIO()):
                    code = cli.main(["browser", "uninstall"])
                self.assertEqual(code, 0)
                self.assertIn("Removed", out.getvalue())
                self.assertFalse(manifest.exists())

                # --browser all and explicit individual flags.
                out = io.StringIO()
                with redirect_stdout(out), redirect_stderr(io.StringIO()):
                    code = cli.main(["browser", "install", "--browser", "all"])
                self.assertEqual(code, 0)
                for browser in bridge.BROWSERS:
                    self.assertTrue(
                        bridge.manifest_path(browser, home=home, platform="linux").is_file(),
                        browser,
                    )
                self.assertTrue(
                    (
                        home / ".mozilla" / "native-messaging-hosts"
                        / f"{bridge.NATIVE_HOST_NAME}.json"
                    ).is_file()
                )

                out = io.StringIO()
                with redirect_stdout(out), redirect_stderr(io.StringIO()):
                    code = cli.main(["browser", "uninstall", "--all"])
                self.assertEqual(code, 0)
                self.assertFalse(
                    (home / ".mozilla" / "native-messaging-hosts"
                     / f"{bridge.NATIVE_HOST_NAME}.json").exists()
                )

                out = io.StringIO()
                with redirect_stdout(out), redirect_stderr(io.StringIO()):
                    code = cli.main(["browser", "install", "--firefox"])
                self.assertEqual(code, 0)
                self.assertTrue(
                    (home / ".mozilla" / "native-messaging-hosts"
                     / f"{bridge.NATIVE_HOST_NAME}.json").is_file()
                )
                self.assertFalse(manifest.exists())

                # Clean build step produces separate chrome/firefox folders.
                dist = home / "dist-output"
                out = io.StringIO()
                with redirect_stdout(out), redirect_stderr(io.StringIO()):
                    code = cli.main(["browser", "build", "--output", str(dist)])
                self.assertEqual(code, 0)
                chrome_manifest = json.loads(
                    (dist / "chrome" / "manifest.json").read_text(encoding="utf-8")
                )
                firefox_manifest = json.loads(
                    (dist / "firefox" / "manifest.json").read_text(encoding="utf-8")
                )
                self.assertEqual(
                    chrome_manifest["background"], {"service_worker": "background.js"}
                )
                self.assertEqual(
                    firefox_manifest["background"],
                    {"scripts": ["compat.js", "background.js"]},
                )
                self.assertEqual(
                    firefox_manifest["browser_specific_settings"]["gecko"]["id"],
                    bridge.FIREFOX_EXTENSION_ID,
                )


if __name__ == "__main__":
    unittest.main()
