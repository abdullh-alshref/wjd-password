# wjd password

A lightweight, zero-knowledge CLI password manager built in Python for Linux, macOS, and Windows. Everything is encrypted locally; the Git repository contains only source code and documentation.

## Features

- **Strong encryption:** `Argon2id` + `HKDF-SHA256` key derivation and `AES-256-GCM` authenticated encryption.
- **Rich credential records:** username, password, URL, notes, tags, created/updated timestamps, password age, and password history.
- **Password generator:** random passwords with configurable character classes, ambiguous-character avoidance, and Diceware-style passphrases.
- **Security audit:** detects weak, reused, and stale passwords.
- **Vault management:** encrypted backups, restore, export/import, rename, and master-password rekeying.
- **Timed unlock session:** cache the derived key for a configurable TTL (default 5 minutes) instead of typing the master password every command.
- **Clipboard safety:** copies secrets to the clipboard and clears them automatically after 20 seconds using a detached helper process.
- **Script-friendly:** `--json` output on `list`, `search`, `tags`, `audit`, `stats`, `history`, and `backups`, plus `get --field` for single values.
- **Cross-platform:** native console script on Linux, macOS, and Windows, with platform clipboard support, Windows ANSI color enabling, and UTF-8 console output.
- **Welcome banner:** shows the tool name, version, live vault status, and the GitHub profile link detected from the repository's git remote on startup and `wjd --help`.
- **Backward compatible:** vaults created by v0.1 are read transparently and upgraded in memory on the next save.

## Security Design

| Layer | Implementation |
| :--- | :--- |
| Key derivation | Argon2id (`t=3`, `m=65536 KiB`, `p=2`) followed by HKDF-SHA256 |
| Encryption | AES-256-GCM with a fresh 96-bit nonce per save; any tampering raises an authentication error |
| Vault format | `MAGIC(4) \|\| salt(16) \|\| nonce(12) \|\| ciphertext` at `~/.wjd_pass/vault.enc` |
| File permissions | Data directory `0700`, vault/session/backup/export files `0600`, atomic write + fsync |
| Session | Derived key stored in `~/.wjd_pass/session.json` with an expiry timestamp; overwritten with zeros before deletion |
| Metadata privacy | All metadata (URLs, notes, tags, history) lives inside the encrypted vault |
| Repository hygiene | `.gitignore` excludes `*.enc`, `.venv/`, build artifacts, caches, and env files |

The master password is never stored. If you lose it, the vault cannot be recovered.

## Installation

**Prerequisites:** Python 3.10 or newer (with `venv` and `pip`) and Git. macOS and Windows have native clipboard providers via `pyperclip`; on Linux install a clipboard tool (`xclip`, `xsel`, or `wl-clipboard` for Wayland). Without a clipboard tool, `wjd get --show` still prints passwords.

### Linux

```bash
# Debian/Ubuntu (optional clipboard tool):
sudo apt update && sudo apt install -y git python3 python3-venv python3-pip xclip
# Fedora: sudo dnf install -y git python3 python3-pip xclip
# Arch:   sudo pacman -S --needed git python python-pip xclip
# Wayland: use `wl-clipboard` instead of `xclip`

git clone https://github.com/abdullh-alshref/wjd-password.git
cd wjd-password
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
wjd --version
```

### macOS

```bash
# If needed: brew install python git
git clone https://github.com/abdullh-alshref/wjd-password.git
cd wjd-password
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
wjd --version
```

Clipboard support uses the built-in `pbcopy`/`pbpaste` through `pyperclip`; no extra packages are required.

### Windows (PowerShell)

```powershell
# Install Python 3.10+ from python.org (enable "Add python.exe to PATH"),
# or: winget install Python.Python.3.12

git clone https://github.com/abdullh-alshref/wjd-password.git
cd wjd-password
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
wjd --version
```

If PowerShell blocks virtualenv activation, allow it for the current session or use `cmd`:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

```bat
.venv\Scripts\activate.bat
```

Clipboard support uses the native Windows clipboard through `pyperclip`; no extra tools are required. `wjd` is available whenever the virtual environment is active.

### Optional: install with pipx or run without installing

```bash
# Isolated global install from a clone (Linux/macOS/Windows with pipx)
pipx install .

# Or run directly from the source tree without installing
python -m pip install -r requirements.txt
python -m wjd_pass
```

Package dependencies: `cryptography`, `argon2-cffi`, `pyperclip`.

## Quick Start

```bash
wjd init                                  # create vault and set master password
wjd add github -u you --url https://github.com --tags dev,work
wjd list                                  # metadata view, no passwords
wjd get github                            # copy password to clipboard
wjd get github --show                     # print password to terminal instead
wjd unlock -t 300                         # optional: unlock a 5-minute session
wjd audit                                 # check weak, reused, stale passwords
wjd lock
```

Run `wjd` with no arguments or `wjd --help` for the welcome banner and full command list.

## Welcome Banner

The banner appears when running `wjd` without arguments and before `wjd --help`. It shows the tool name and version, the GitHub profile link, and the current vault/session status:

```text
╭────────────────────────────────────────────────────────────────────╮
│ wjd password  v0.3.0                                               │
│ Local zero-knowledge password manager                              │
│ GitHub  https://github.com/abdullh-alshref                         │
│ Crypto  Argon2id · HKDF-SHA256 · AES-256-GCM                       │
│ Status  LOCKED                                                     │
├────────────────────────────────────────────────────────────────────┤
│ init       Create a new encrypted vault                            │
│ ...                                                                │
╰────────────────────────────────────────────────────────────────────╯
```

The GitHub profile link is detected at runtime from the repository's `origin` remote (SSH or HTTPS URL, e.g. `git@github.com:owner/repo.git` → `https://github.com/owner`). When installed outside a git checkout, it falls back to the author's profile.

## Commands

### Vault & Session

| Command | Description |
| :--- | :--- |
| `wjd init` | Create a new encrypted vault (requires a strong master password, min 12 chars) |
| `wjd unlock [-t SECONDS]` | Unlock a timed session (default 300s) |
| `wjd lock` | Lock the vault and securely clear the session |
| `wjd status` | Show vault file info, session state, and entry count if unlocked |
| `wjd rekey` | Change the master password and re-encrypt the vault |
| `wjd version` | Show version and crypto parameters |

### Credentials

| Command | Description |
| :--- | :--- |
| `wjd add SERVICE [-u USER] [--url URL] [--notes TEXT] [-t TAG ...] [--tags a,b]` | Add or update an entry; generates a password by default |
| `wjd get SERVICE [--show] [--copy] [--field FIELD]` | Show details and copy password; `--show` prints it; `--field` prints one value |
| `wjd show SERVICE` | Same as `get --show` |
| `wjd edit SERVICE [-u USER] [--url URL] [--notes TEXT] [-t TAG ...] [--clear-tags]` | Edit metadata |
| `wjd edit SERVICE --generate [-l LENGTH]` | Rotate password with a generated one (stored in history) |
| `wjd edit SERVICE --manual` | Set a password interactively |
| `wjd rm SERVICE [-y]` | Remove an entry (`--yes` skips confirmation) |
| `wjd rename OLD NEW` | Rename an entry |
| `wjd history SERVICE [--show] [--clear] [--json]` | View/reveal/clear old passwords (last 5 kept) |

### Discovery

| Command | Description |
| :--- | :--- |
| `wjd list [--tag TAG] [--sort name\|updated\|created\|strength] [--reverse] [-v] [--json]` | List entries with metadata (never prints passwords) |
| `wjd search QUERY [-v] [--json]` | Case-insensitive search across name, username, URL, notes, tags |
| `wjd tags [--json]` | List tags and usage counts |
| `wjd audit [--days 90] [--json]` | Report weak, reused, and stale passwords |
| `wjd stats [--json]` | Vault size, entry counts, tag list, history count, entropy summary |

### Generation

```bash
wjd gen                          # 24-char password, printed and copied
wjd gen 32 --no-symbols          # 32 chars without symbols
wjd gen --avoid-ambiguous        # skip O/0, l/1, I, etc.
wjd gen --passphrase --words 5   # word-based passphrase
wjd gen -n 5                     # print 5 passwords (not copied)
wjd gen -l 16 --no-copy          # print only
```

`add` and `edit --generate` accept the same generation options (`-l`, `--no-symbols`, `--no-digits`, `--no-upper`, `--no-lower`, `--avoid-ambiguous`, `--passphrase`, `--words`, `--separator`, `--capitalize`).

### Backup, Export & Import

| Command | Description |
| :--- | :--- |
| `wjd backup [--dir PATH]` | Create a timestamped encrypted copy in `~/.wjd_pass/backups` (or custom dir) |
| `wjd backups [--json]` | List available backups |
| `wjd restore FILE\|latest` | Verify a backup's master password and restore it (auto-backs up current vault first) |
| `wjd export FILE [--force]` | Write an encrypted copy of the vault to any path |
| `wjd import FILE [--overwrite]` | Merge entries from another encrypted vault/backup (requires that file's master password) |

All backup/export files are encrypted with the vault's master password and written with `0600` permissions.

## Stored Metadata

Each entry in the encrypted vault contains:

```json
{
  "username": "you",
  "password": "…",
  "url": "https://github.com",
  "notes": "personal account",
  "tags": ["dev", "work"],
  "created_at": "2026-12-23T10:00:00+00:00",
  "updated_at": "2026-12-23T10:05:00+00:00",
  "password_updated_at": "2026-12-23T10:05:00+00:00",
  "history": [
    {
      "password": "previous-password",
      "replaced_at": "2026-12-23T10:05:00+00:00",
      "strength": "Strong"
    }
  ]
}
```

`history` keeps the last 5 rotated passwords inside the encrypted vault. Vaults from older versions are normalized automatically in memory and persisted in v2 format on the next save.

## Scripting Examples

```bash
# Username for a service (no formatting, no password prompt if session unlocked)
wjd get github --field username

# List entries as JSON (passwords are never included)
wjd list --json | jq '.[].name'

# Audit report as JSON
wjd audit --json | jq '.weak, .reused, .stale'

# Unlock once, then run commands without master prompts until lock/expiry
wjd unlock -t 600
wjd list
wjd lock
```

## Cross-Platform Notes

| Area | Linux | macOS | Windows |
| :--- | :--- | :--- | :--- |
| Default data directory | `~/.wjd_pass/` | `~/.wjd_pass/` | `%USERPROFILE%\.wjd_pass\` |
| Clipboard copy | `wl-copy`, `xclip`, or `xsel` (or `pyperclip`) | built-in `pbcopy`/`pbpaste` via `pyperclip` | native Windows clipboard via `pyperclip` |
| Activate venv | `source .venv/bin/activate` | `source .venv/bin/activate` | `.\.venv\Scripts\Activate.ps1` |
| Console script | `wjd` | `wjd` | `wjd` (`wjd.exe`) |

- **Python:** 3.10+ on all platforms; `python -m wjd_pass` works as an alternative to the `wjd` entry point.
- **Terminal output:** UTF-8 is enforced for stdout/stderr so box-drawing characters render correctly. ANSI colors are enabled automatically on Windows consoles and disabled when output is piped or `NO_COLOR` is set.
- **Clipboard safety:** copied secrets are cleared after `WJD_CLIPBOARD_TTL` seconds (default 20) by a detached helper process using POSIX session detachment or Windows detached-process flags.
- **File permissions:** POSIX systems apply `0700` to the data directory and `0600` to vault, session, backup, and export files; Windows files live under the user profile and inherit its ACLs.

## Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `WJD_VAULT_PATH` | `~/.wjd_pass/vault.enc` | Vault file location |
| `WJD_SESSION_PATH` | `~/.wjd_pass/session.json` | Session file location |
| `WJD_BACKUP_DIR` | `~/.wjd_pass/backups` | Backup/restore directory |
| `WJD_CLIPBOARD_TTL` | `20` | Seconds before clipboard auto-clear (0 disables) |

On Windows the default paths resolve under `%USERPROFILE%\.wjd_pass\`.

## Project Structure

```
wjd_pass/
  cli.py        # Argument parser, commands, banner, cross-platform terminal formatting
  crypto.py     # Argon2id + HKDF-SHA256 key derivation, AES-256-GCM vault crypto
  generator.py  # Password/passphrase generation and strength scoring
  storage.py    # Atomic vault persistence, schema normalization, sessions, backups
  clipboard.py  # Cross-platform clipboard copy plus detached auto-clear helper
  remote.py     # GitHub profile detection from the git origin remote
  __main__.py   # Enables `python -m wjd_pass`
tests/
  test_wjd.py   # Crypto, storage, generator, remote detection, and end-to-end CLI tests
```

## Development

```bash
python -m unittest discover -s tests -v
```

Vault format v1 (`WJD1`) is unchanged, so existing vaults and backups remain readable.

## Author

Abdullah Shaker — [github.com/abdullh-alshref](https://github.com/abdullh-alshref)
