# wjd password

A lightweight, zero-knowledge CLI password manager built in Python for Linux/WSL. Everything is encrypted locally; the Git repository contains only source code and documentation.

## Features

- **Strong encryption:** `Argon2id` + `HKDF-SHA256` key derivation and `AES-256-GCM` authenticated encryption.
- **Rich credential records:** username, password, URL, notes, tags, created/updated timestamps, password age, and password history.
- **Password generator:** random passwords with configurable character classes, ambiguous-character avoidance, and Diceware-style passphrases.
- **Security audit:** detects weak, reused, and stale passwords.
- **Vault management:** encrypted backups, restore, export/import, rename, and master-password rekeying.
- **Timed unlock session:** cache the derived key for a configurable TTL (default 5 minutes) instead of typing the master password every command.
- **Clipboard safety:** copies secrets to the clipboard and clears them automatically after 20 seconds using a detached helper process.
- **Script-friendly:** `--json` output on `list`, `search`, `tags`, `audit`, `stats`, `history`, and `backups`, plus `get --field` for single values.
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

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

Dependencies: `cryptography`, `argon2-cffi`, `pyperclip` (clipboard fallback uses `wl-copy`, `xclip`, or `xsel` if installed).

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

Run `wjd` with no arguments for the status banner, or `wjd --help` for all commands.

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

## Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `WJD_VAULT_PATH` | `~/.wjd_pass/vault.enc` | Vault file location |
| `WJD_SESSION_PATH` | `~/.wjd_pass/session.json` | Session file location |
| `WJD_BACKUP_DIR` | `~/.wjd_pass/backups` | Backup/restore directory |
| `WJD_CLIPBOARD_TTL` | `20` | Seconds before clipboard auto-clear (0 disables) |

## Project Structure

```
wjd_pass/
  cli.py        # Argument parser, commands, formatting, banner
  crypto.py     # Argon2id + HKDF-SHA256 key derivation, AES-256-GCM vault crypto
  generator.py  # Password/passphrase generation and strength scoring
  storage.py    # Atomic vault persistence, schema normalization, sessions, backups
  clipboard.py  # Clipboard copy plus detached auto-clear helper
tests/
  test_wjd.py   # Crypto, storage, generator, and end-to-end CLI tests
```

## Development

```bash
.venv/bin/python -m unittest discover -s tests -v
```

Vault format v1 (`WJD1`) is unchanged, so existing vaults and backups remain readable.

## Author

Abdullah Shaker — [github.com/abdullh-alshref](https://github.com/abdullh-alshref)
