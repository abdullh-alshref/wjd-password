"""Test suite for wjd password (run: python -m unittest discover -s tests)."""

from __future__ import annotations

import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

_TMP = Path(tempfile.mkdtemp(prefix="wjd-tests-"))
os.environ["WJD_VAULT_PATH"] = str(_TMP / "vault.enc")
os.environ["WJD_SESSION_PATH"] = str(_TMP / "session.json")
os.environ["WJD_BACKUP_DIR"] = str(_TMP / "backups")

from cryptography.exceptions import InvalidTag  # noqa: E402

from wjd_pass import __version__, clipboard, cli, storage  # noqa: E402
from wjd_pass.crypto import decrypt_vault, encrypt_vault  # noqa: E402
from wjd_pass.generator import (  # noqa: E402
    generate_passphrase,
    generate_password,
    password_strength,
)
from wjd_pass.remote import (  # noqa: E402
    DEFAULT_GITHUB_PROFILE,
    detect_github_profile,
    parse_github_profile,
)

MASTER = "Correct-Horse-Battery-Staple-42"
NEW_MASTER = "Another-Very-Strong-Master-99!"


class Base(unittest.TestCase):
    def setUp(self) -> None:
        for path in (
            storage.DEFAULT_VAULT_PATH,
            storage.DEFAULT_SESSION_PATH,
            storage.DEFAULT_VAULT_PATH.with_suffix(".bak"),
        ):
            path.unlink(missing_ok=True)
        for path in _TMP.glob("export-*.enc"):
            path.unlink(missing_ok=True)
        backup_dir = _TMP / "backups"
        if backup_dir.exists():
            for path in backup_dir.iterdir():
                if path.is_file():
                    path.unlink()
        storage.save_vault({"entries": {}}, MASTER)


class GeneratorTests(unittest.TestCase):
    def test_generate_password_options(self) -> None:
        pw = generate_password(32)
        self.assertEqual(len(pw), 32)
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))
        self.assertTrue(any(not c.isalnum() for c in pw))

        digits = generate_password(16, use_symbols=False, use_upper=False, use_lower=False)
        self.assertTrue(digits.isdigit())

        no_symbols = generate_password(40, use_symbols=False)
        self.assertTrue(all(c.isalnum() for c in no_symbols))

        clean = generate_password(64, avoid_ambiguous=True)
        self.assertTrue(all(c not in "Il1O0o|`'\"{}[]()/\\" for c in clean))

        with self.assertRaises(ValueError):
            generate_password(3)
        with self.assertRaises(ValueError):
            generate_password(12, use_lower=False, use_upper=False, use_digits=False, use_symbols=False)

    def test_passphrase(self) -> None:
        phrase = generate_passphrase(4, separator=".")
        self.assertEqual(len(phrase.split(".")), 4)
        with self.assertRaises(ValueError):
            generate_passphrase(2)

    def test_strength(self) -> None:
        self.assertEqual(password_strength("123456")["label"], "Very Weak")
        self.assertEqual(password_strength("")["score"], 0)
        strong = password_strength(generate_password(32))
        self.assertGreaterEqual(strong["score"], 3)
        self.assertGreater(strong["entropy_bits"], 80)


class CryptoTests(unittest.TestCase):
    def test_roundtrip_and_tamper(self) -> None:
        blob = encrypt_vault(b"secret payload", MASTER)
        self.assertEqual(decrypt_vault(blob, MASTER), b"secret payload")
        with self.assertRaises(InvalidTag):
            decrypt_vault(blob, "wrong password")
        tampered = bytearray(blob)
        tampered[-1] ^= 0x01
        with self.assertRaises(InvalidTag):
            decrypt_vault(bytes(tampered), MASTER)
        with self.assertRaises(ValueError):
            decrypt_vault(b"NOPE" + blob[4:], MASTER)


class StorageTests(Base):
    def test_legacy_vault_is_normalized(self) -> None:
        legacy = {"entries": {"old": {"username": "u", "password": "p"}}}
        storage.DEFAULT_VAULT_PATH.write_bytes(
            encrypt_vault(json.dumps(legacy).encode("utf-8"), MASTER)
        )
        data = storage.load_vault(MASTER)
        self.assertEqual(data["version"], storage.VAULT_VERSION)
        entry = data["entries"]["old"]
        self.assertEqual(entry["tags"], [])
        self.assertIn("created_at", entry)
        self.assertIn("password_updated_at", entry)
        self.assertEqual(entry["history"], [])

    def test_backup_and_export(self) -> None:
        storage.save_vault({"entries": {"a": {"username": "u", "password": "p"}}}, MASTER)
        backup = storage.create_backup()
        self.assertTrue(backup.exists())
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)
        self.assertEqual(storage.load_vault(MASTER, backup)["entries"]["a"]["username"], "u")

        dest = _TMP / "export-1.enc"
        storage.export_vault_file(dest)
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            storage.export_vault_file(dest)
        storage.export_vault_file(dest, overwrite=True)

    def test_session_lifecycle(self) -> None:
        storage.save_vault({"entries": {}}, MASTER)
        storage.create_session(MASTER, ttl_seconds=60)
        session = storage.get_active_session()
        self.assertIsNotNone(session)
        self.assertEqual(len(session[0]), 32)
        self.assertGreater(storage.session_remaining(), 0)

        payload = json.loads(storage.DEFAULT_SESSION_PATH.read_text())
        payload["expires_at"] = 0
        storage.DEFAULT_SESSION_PATH.write_text(json.dumps(payload))
        self.assertIsNone(storage.get_active_session())
        self.assertFalse(storage.DEFAULT_SESSION_PATH.exists())

        storage.create_session(MASTER, ttl_seconds=60)
        storage.clear_session()
        self.assertFalse(storage.DEFAULT_SESSION_PATH.exists())


class CliBase(Base):
    def run_cli(
        self,
        argv: list[str],
        passwords: tuple[str, ...] = (),
    ) -> tuple[int, str, str, object]:
        out, err = io.StringIO(), io.StringIO()
        password_iter = iter(passwords)

        def fake_getpass(prompt: str = "") -> str:
            try:
                return next(password_iter)
            except StopIteration:
                raise AssertionError(f"Unexpected password prompt: {prompt!r}")

        with (
            patch("wjd_pass.cli.getpass.getpass", side_effect=fake_getpass),
            patch("wjd_pass.cli._copy", return_value=True) as mock_copy,
            patch("sys.stdin", io.StringIO("")),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue(), mock_copy

    def add_entry(
        self,
        service: str = "github",
        username: str = "dev",
        extra: tuple[str, ...] = (),
    ) -> tuple[int, str, str, object]:
        return self.run_cli(
            ["add", service, "-u", username, *extra],
            passwords=(MASTER,),
        )

    def get_entry(self, service: str = "github") -> dict:
        data = storage.load_vault(MASTER)
        return data["entries"][service]


class CliCoreTests(CliBase):
    def test_init_refuses_overwrite_then_creates(self) -> None:
        code, _, err, _ = self.run_cli(["init"], passwords=())
        self.assertEqual(code, 1)
        self.assertIn("already exists", err)

        storage.DEFAULT_VAULT_PATH.unlink()
        code, out, _, _ = self.run_cli(["init"], passwords=(MASTER, MASTER))
        self.assertEqual(code, 0)
        self.assertTrue(storage.DEFAULT_VAULT_PATH.exists())
        self.assertIn("initialized", out)

    def test_add_metadata_list_get_search_tags(self) -> None:
        code, out, err, mock_copy = self.add_entry(
            extra=("--url", "https://github.com", "--tags", "dev,work", "--notes", "main account"),
        )
        self.assertEqual(code, 0, err)
        self.assertIn("Saved", out)
        entry = self.get_entry()
        self.assertEqual(entry["username"], "dev")
        self.assertEqual(entry["url"], "https://github.com")
        self.assertEqual(entry["tags"], ["dev", "work"])
        self.assertEqual(entry["notes"], "main account")
        self.assertEqual(len(entry["password"]), 24)
        mock_copy.assert_called_once_with(entry["password"])

        code, out, _, _ = self.run_cli(["list", "--json"], passwords=(MASTER,))
        self.assertEqual(code, 0)
        listed = json.loads(out)
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["name"], "github")
        self.assertNotIn("password", listed[0])
        self.assertEqual(listed[0]["tags"], ["dev", "work"])

        code, out, _, _ = self.run_cli(["list", "-v"], passwords=(MASTER,))
        self.assertIn("github", out)
        self.assertIn("https://github.com", out)
        self.assertNotIn(entry["password"], out)

        code, out, _, _ = self.run_cli(["list", "--tag", "work", "--json"], passwords=(MASTER,))
        self.assertEqual(len(json.loads(out)), 1)
        code, out, _, _ = self.run_cli(["list", "--tag", "nope"], passwords=(MASTER,))
        self.assertIn("No entries", out)

        code, out, _, _ = self.run_cli(["get", "github", "--field", "username"], passwords=(MASTER,))
        self.assertEqual(out.strip(), "dev")
        code, out, _, _ = self.run_cli(["get", "github", "--field", "password"], passwords=(MASTER,))
        self.assertEqual(out.strip(), entry["password"])

        code, out, _, mock_copy = self.run_cli(["get", "github"], passwords=(MASTER,))
        self.assertEqual(code, 0)
        self.assertIn("dev", out)
        self.assertNotIn(entry["password"], out)
        mock_copy.assert_called_once_with(entry["password"])

        code, out, _, mock_copy = self.run_cli(["get", "github", "--show"], passwords=(MASTER,))
        self.assertIn(entry["password"], out)
        mock_copy.assert_not_called()

        code, out, _, mock_copy = self.run_cli(["show", "github"], passwords=(MASTER,))
        self.assertIn(entry["password"], out)

        code, out, _, _ = self.run_cli(["search", "main"], passwords=(MASTER,))
        self.assertIn("github", out)
        code, out, _, _ = self.run_cli(["search", "zzz"], passwords=(MASTER,))
        self.assertIn("No matches", out)
        code, out, _, _ = self.run_cli(["search", "zzz", "--json"], passwords=(MASTER,))
        self.assertEqual(json.loads(out), [])

        code, out, _, _ = self.run_cli(["tags", "--json"], passwords=(MASTER,))
        self.assertEqual(json.loads(out), {"dev": 1, "work": 1})

    def test_missing_entry_and_auth_errors(self) -> None:
        code, _, err, _ = self.run_cli(["get", "missing"], passwords=(MASTER,))
        self.assertEqual(code, 1)
        self.assertIn("not found", err)
        code, _, err, _ = self.run_cli(["list"], passwords=("wrong-password-123",))
        self.assertEqual(code, 1)
        self.assertIn("Invalid master password", err)

    def test_unlock_session_and_lock(self) -> None:
        code, out, _, _ = self.run_cli(["unlock", "-t", "60"], passwords=(MASTER,))
        self.assertEqual(code, 0)
        self.assertTrue(storage.DEFAULT_SESSION_PATH.exists())

        # Active session means no master prompt needed.
        code, out, err, _ = self.run_cli(["add", "gitlab", "-u", "dev"], passwords=())
        self.assertEqual(code, 0, err)

        code, out, _, _ = self.run_cli(["status"], passwords=())
        self.assertIn("UNLOCKED", out)
        self.assertIn("Entries : 1", out)

        code, out, _, _ = self.run_cli(["lock"], passwords=())
        self.assertIn("locked", out.lower())
        self.assertFalse(storage.DEFAULT_SESSION_PATH.exists())

        code, out, _, _ = self.run_cli(["status"], passwords=())
        self.assertIn("LOCKED", out)

    def test_banner_runs_without_command(self) -> None:
        with patch("wjd_pass.cli.detect_github_profile", return_value="https://github.com/octocat"):
            code, out, _, _ = self.run_cli([])
        self.assertEqual(code, 0)
        self.assertIn("wjd password", out)
        self.assertIn(f"v{__version__}", out)
        self.assertIn("https://github.com/octocat", out)
        self.assertIn("LOCKED", out)

    def test_help_prints_banner_then_help(self) -> None:
        with patch("wjd_pass.cli.detect_github_profile", return_value="https://github.com/octocat"):
            code, out, _, _ = self.run_cli(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("wjd password", out)
        self.assertIn(f"v{__version__}", out)
        self.assertIn("https://github.com/octocat", out)
        self.assertIn("usage: wjd", out)
        self.assertIn("init", out)
        self.assertLess(out.index("wjd password"), out.index("usage: wjd"))

    def test_version_command_includes_github(self) -> None:
        with patch("wjd_pass.cli.detect_github_profile", return_value="https://github.com/octocat"):
            code, out, _, _ = self.run_cli(["version"])
        self.assertEqual(code, 0)
        self.assertIn(f"v{__version__}", out)
        self.assertIn("https://github.com/octocat", out)


class CliEntryManagementTests(CliBase):
    def test_edit_history_rename_and_rm(self) -> None:
        self.add_entry(extra=("--tags", "dev",))
        old_password = self.get_entry()["password"]

        code, _, err, _ = self.run_cli(
            ["edit", "github", "--notes", "rotated later", "--tag", "work", "--tag", "prod"],
            passwords=(MASTER,),
        )
        self.assertEqual(code, 0, err)
        entry = self.get_entry()
        self.assertEqual(entry["notes"], "rotated later")
        self.assertEqual(entry["tags"], ["prod", "work"])

        code, _, _, _ = self.run_cli(["edit", "github", "--clear-tags"], passwords=(MASTER,))
        self.assertEqual(code, 0)
        self.assertEqual(self.get_entry()["tags"], [])

        code, out, err, mock_copy = self.run_cli(
            ["edit", "github", "--generate", "-l", "32"], passwords=(MASTER,)
        )
        self.assertEqual(code, 0, err)
        entry = self.get_entry()
        self.assertEqual(len(entry["password"]), 32)
        self.assertNotEqual(entry["password"], old_password)
        self.assertEqual(len(entry["history"]), 1)
        self.assertEqual(entry["history"][0]["password"], old_password)
        mock_copy.assert_called_once_with(entry["password"])

        code, out, _, _ = self.run_cli(["history", "github"], passwords=(MASTER,))
        self.assertEqual(code, 0)
        self.assertIn("hidden", out)
        self.assertNotIn(old_password, out)

        code, out, _, _ = self.run_cli(["history", "github", "--show"], passwords=(MASTER,))
        self.assertIn(old_password, out)

        code, out, _, _ = self.run_cli(["history", "github", "--json"], passwords=(MASTER,))
        payload = json.loads(out)
        self.assertEqual(len(payload["history"]), 1)
        self.assertNotIn("password", payload["history"][0])

        code, out, _, _ = self.run_cli(["history", "github", "--json", "--show"], passwords=(MASTER,))
        self.assertEqual(json.loads(out)["history"][0]["password"], old_password)

        code, out, _, _ = self.run_cli(["history", "github", "--clear"], passwords=(MASTER,))
        self.assertEqual(code, 0)
        self.assertEqual(self.get_entry()["history"], [])

        code, _, err, _ = self.run_cli(["edit", "github"], passwords=(MASTER,))
        self.assertEqual(code, 1)
        self.assertIn("Nothing to update", err)

        code, _, _, _ = self.run_cli(["rename", "github", "git"], passwords=(MASTER,))
        self.assertEqual(code, 0)
        data = storage.load_vault(MASTER)
        self.assertIn("git", data["entries"])
        self.assertNotIn("github", data["entries"])

        code, _, err, _ = self.run_cli(["rename", "missing", "x"], passwords=(MASTER,))
        self.assertEqual(code, 1)

        code, out, _, _ = self.run_cli(["rm", "git", "--yes"], passwords=(MASTER,))
        self.assertEqual(code, 0)
        self.assertNotIn("git", storage.load_vault(MASTER)["entries"])
        code, _, err, _ = self.run_cli(["rm", "git", "-y"], passwords=(MASTER,))
        self.assertEqual(code, 1)

    def test_edit_generate_with_force_update_conflict(self) -> None:
        self.add_entry()
        # Non-interactive duplicate add without --force fails
        code, _, err, _ = self.add_entry()
        self.assertEqual(code, 1)
        self.assertIn("exists", err)

        old_pw = self.get_entry()["password"]
        code, _, err, _ = self.run_cli(
            ["add", "github", "-u", "newuser", "--force", "--keep-password"],
            passwords=(MASTER,),
        )
        self.assertEqual(code, 0, err)
        entry = self.get_entry()
        self.assertEqual(entry["username"], "newuser")
        self.assertEqual(entry["password"], old_pw)
        self.assertEqual(entry["history"], [])

        code, _, err, _ = self.run_cli(
            ["add", "github", "-u", "newuser2", "--force"],
            passwords=(MASTER,),
        )
        self.assertEqual(code, 0, err)
        entry = self.get_entry()
        self.assertNotEqual(entry["password"], old_pw)
        self.assertEqual(entry["history"][0]["password"], old_pw)


class CliPowerTests(CliBase):
    def test_gen_options(self) -> None:
        code, out, _, mock_copy = self.run_cli(["gen", "20", "--no-symbols"])
        self.assertEqual(code, 0)
        first = out.splitlines()[0].strip()
        self.assertEqual(len(first), 20)
        self.assertTrue(first.isalnum())
        mock_copy.assert_called_once_with(first)

        code, out, _, mock_copy = self.run_cli(["gen", "-l", "16", "--no-copy"])
        self.assertEqual(code, 0)
        mock_copy.assert_not_called()
        self.assertEqual(len(out.splitlines()[0].strip()), 16)

        code, out, _, mock_copy = self.run_cli(
            ["gen", "--passphrase", "--words", "4", "--separator", ".", "-n", "2"]
        )
        self.assertEqual(code, 0)
        generated = [line.split(". ", 1)[1] for line in out.splitlines()[:2]]
        self.assertTrue(all(len(p.split(".")) == 4 for p in generated))
        mock_copy.assert_not_called()

        code, _, err, _ = self.run_cli(["gen", "--count", "0"])
        self.assertEqual(code, 1)
        self.assertIn("count", err)

    def test_audit_and_stats(self) -> None:
        # Two accounts sharing a weak manual password
        for service in ("alpha", "beta"):
            code, _, err, _ = self.run_cli(
                ["add", service, "-u", "user", "--manual", "--no-copy"],
                passwords=(MASTER, "password", "password"),
            )
            self.assertEqual(code, 0, err)

        code, out, _, _ = self.run_cli(["audit", "--json"], passwords=(MASTER,))
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["entries"], 2)
        self.assertEqual(len(report["weak"]), 2)
        self.assertEqual(report["reused"], [["alpha", "beta"]])
        self.assertEqual(report["stale"], [])

        code, out, _, _ = self.run_cli(["audit", "--days", "0"], passwords=(MASTER,))
        self.assertEqual(code, 0)
        self.assertIn("Old passwords", out)

        code, out, _, _ = self.run_cli(["stats", "--json"], passwords=(MASTER,))
        self.assertEqual(code, 0)
        stats = json.loads(out)
        self.assertEqual(stats["entries"], 2)
        self.assertEqual(stats["strength_distribution"]["Very Weak"], 2)
        self.assertGreater(stats["vault_size_bytes"], 0)

        code, out, _, _ = self.run_cli(["stats"], passwords=(MASTER,))
        self.assertIn("Vault statistics", out)

    def test_backup_restore_export_import_rekey(self) -> None:
        self.add_entry()
        original_pw = self.get_entry()["password"]

        code, out, _, _ = self.run_cli(["backup"], passwords=())
        self.assertEqual(code, 0)
        self.assertIn("backup", out.lower())
        backups = sorted((_TMP / "backups").glob("*.enc"))
        self.assertEqual(len(backups), 1)

        code, out, _, _ = self.run_cli(["backups", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)), 1)

        export_path = _TMP / "export-1.enc"
        code, _, _, _ = self.run_cli(["export", str(export_path)])
        self.assertEqual(code, 0)
        code, _, err, _ = self.run_cli(["export", str(export_path)])
        self.assertEqual(code, 1)
        self.assertIn("exists", err)
        code, _, _, _ = self.run_cli(["export", str(export_path), "--force"])
        self.assertEqual(code, 0)

        # Import into same vault: everything skipped
        code, out, _, _ = self.run_cli(
            ["import", str(export_path)], passwords=(MASTER, MASTER)
        )
        self.assertEqual(code, 0)
        self.assertIn("0 added", out)
        self.assertIn("1 skipped", out)

        # Add second entry, then restore backup -> second entry disappears
        code, _, err, _ = self.run_cli(
            ["add", "gitlab", "-u", "dev"], passwords=(MASTER,)
        )
        self.assertEqual(code, 0, err)
        self.assertIn("gitlab", storage.load_vault(MASTER)["entries"])

        code, out, _, _ = self.run_cli(["restore", str(backups[0])], passwords=(MASTER,))
        self.assertEqual(code, 0)
        self.assertIn("Restored 1 entries", out)
        data = storage.load_vault(MASTER)
        self.assertEqual(list(data["entries"].keys()), ["github"])
        self.assertEqual(data["entries"]["github"]["password"], original_pw)

        # Delete, then import the export to bring it back
        code, _, _, _ = self.run_cli(["rm", "github", "-y"], passwords=(MASTER,))
        self.assertEqual(code, 0)
        export_backup = _TMP / "export-backup.enc"
        code, _, _, _ = self.run_cli(["export", str(export_backup)], passwords=())
        self.assertEqual(code, 0)
        # export_backup is empty vault at this point; use original export (has github)
        code, out, _, _ = self.run_cli(
            ["import", str(export_path)], passwords=(MASTER, MASTER)
        )
        self.assertEqual(code, 0)
        self.assertIn("1 added", out)
        self.assertEqual(storage.load_vault(MASTER)["entries"]["github"]["username"], "dev")

        # Rekey
        code, out, _, _ = self.run_cli(
            ["rekey"], passwords=(MASTER, NEW_MASTER, NEW_MASTER)
        )
        self.assertEqual(code, 0, out)
        with self.assertRaises(InvalidTag):
            storage.load_vault(MASTER)
        self.assertEqual(len(storage.load_vault(NEW_MASTER)["entries"]), 1)

        # Restore latest: the auto safety backup from the earlier restore
        # contains 2 entries (github + gitlab) and uses the old master password.
        code, out, _, _ = self.run_cli(["restore", "latest"], passwords=(MASTER,))
        self.assertEqual(code, 0)
        self.assertIn("Restored 2 entries", out)
        self.assertEqual(len(storage.load_vault(MASTER)["entries"]), 2)

        # Invalid restore file
        bad = _TMP / "bad.enc"
        bad.write_bytes(b"not-a-vault")
        code, _, err, _ = self.run_cli(["restore", str(bad)], passwords=())
        self.assertEqual(code, 1)
        self.assertIn("Not a wjd vault", err)


class ClipboardPlatformTests(unittest.TestCase):
    def test_platform_copy_commands(self) -> None:
        with (
            patch("wjd_pass.clipboard.sys.platform", "darwin"),
            patch("wjd_pass.clipboard.os.name", "posix"),
        ):
            self.assertEqual(clipboard._copy_commands(), [["pbcopy"]])
        with patch("wjd_pass.clipboard.os.name", "nt"):
            self.assertEqual(clipboard._copy_commands(), [["clip"]])
        with (
            patch("wjd_pass.clipboard.sys.platform", "linux"),
            patch("wjd_pass.clipboard.os.name", "posix"),
        ):
            commands = clipboard._copy_commands()
        self.assertIn(["wl-copy"], commands)
        self.assertIn(["xclip", "-selection", "clipboard"], commands)
        self.assertIn(["xsel", "-b", "-i"], commands)

    def test_zero_ttl_does_not_spawn_clearer(self) -> None:
        self.assertFalse(clipboard.schedule_clipboard_clear("secret", 0))


class RemoteDetectionTests(unittest.TestCase):
    def test_parse_github_profile(self) -> None:
        expected = "https://github.com/octocat"
        for remote in (
            "git@github.com:octocat/hello-world.git",
            "git@github.com:octocat/hello-world",
            "https://github.com/octocat/hello-world.git",
            "https://github.com/octocat/hello-world",
            "https://www.github.com/octocat/hello-world.git",
            "https://user@github.com/octocat/hello-world.git",
            "ssh://git@github.com/octocat/hello-world.git",
            "  git@github.com:octocat/hello-world.git\n",
        ):
            self.assertEqual(parse_github_profile(remote), expected, remote)
        for remote in (
            None,
            "",
            "git@gitlab.com:octocat/hello-world.git",
            "https://example.com/octocat/hello-world.git",
            "not a url",
        ):
            self.assertIsNone(parse_github_profile(remote), remote)

    @unittest.skipUnless(shutil.which("git"), "git is not installed")
    def test_detect_from_git_remote(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wjd-remote-") as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "remote", "add", "origin",
                 "git@github.com:octocat/hello-world.git"],
                check=True,
            )
            self.assertEqual(detect_github_profile(repo), "https://github.com/octocat")

    def test_detect_falls_back_without_git_remote(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wjd-nogit-") as tmp:
            self.assertEqual(detect_github_profile(Path(tmp)), DEFAULT_GITHUB_PROFILE)


if __name__ == "__main__":
    unittest.main()
