import pathlib
text = """# wjd password

A lightweight, zero-knowledge CLI password manager built in Python for WSL/Linux. It keeps all encrypted credentials strictly local on the user'\''s machine while storing only source code and documentation in Git.

## Executive Summary (For HR & Non-Technical Reviewers)

- **What was built:** A secure command-line password manager (`wjd`) engineered from scratch in Python.
- **Core problem solved:** Eliminates plain-text password notes, reduces reliance on external cloud vaults, and enforces strict access boundaries between source code and sensitive secrets.
- **Key engineering competencies demonstrated:** Applied cryptography, secure file I/O, session lifecycle management, CLI UX design, dependency management, and Git hygiene.
- **Security posture:** Zero-knowledge architecture with no stored master password, authenticated encryption, and a 5-minute timed unlock session.

## Architecture & Security Design
1. **Key Derivation (`Argon2id` + `HKDF-SHA256`):** Derives a strong symmetric key from the master password at runtime without persisting the master password anywhere.
2. **Authenticated Encryption (`AES-256-GCM`):** Encrypts vault contents with per-operation randomness and integrity verification so tampering is detected immediately.
3. **Session Lifecycle:** `wjd unlock` opens a temporary 5-minute session (`~/.wjd_pass/session.json`), while `wjd lock` clears active session state on demand.
4. **Local Storage & Permissions:** Stores the encrypted vault at `~/.wjd_pass/vault.enc` using atomic write patterns and restrictive `0600` file permissions.
5. **Repository Hygiene:** `.gitignore` blocks `*.enc`, `session.json`, `.venv/`, and build artifacts so secrets are never committed to GitHub.

## Project Structure
- `wjd_pass/cli.py`: Command-line entry point, status banner, prompts, and clipboard handling.
- `wjd_pass/crypto.py`: Key derivation (`Argon2id`, `HKDF-SHA256`) and encryption/decryption (`AES-256-GCM`).
- `wjd_pass/generator.py`: Cryptographically random password generation.
- `wjd_pass/storage.py`: Encrypted vault persistence, atomic writes, and session TTL management.
- `pyproject.toml` & `requirements.txt`: Packaging metadata and Python dependencies (`cryptography`, `argon2-cffi`, `pyperclip`).

## CLI Commands
| Command | Purpose |
| :--- | :--- |
| `wjd init` | Initialize a new encrypted vault and set the master password |
| `wjd unlock` | Unlock a temporary 5-minute session |
| `wjd lock` | Lock the vault and clear the active session |
| `wjd gen` | Generate a strong random password |
| `wjd add` | Add or update a credential entry in the vault |
| `wjd get` | Retrieve a credential and copy the password to the clipboard |
| `wjd rm` | Remove a saved entry |
| `wjd list` | List stored account names |

## Local Setup & Usage
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .

wjd init
wjd unlock
wjd add github -u developer
wjd get github
wjd list
wjd lock
