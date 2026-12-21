# wjd password
wjd password is a lightweight, local, zero-knowledge CLI password manager written in Python for personal use. It operates without external servers, cloud databases, or graphical interfaces, keeping the attack surface as small as possible.
All sensitive data stays on your local machine inside a single encrypted vault file, while the private GitHub repository contains only the source code and documentation
.
The cryptographic pipeline combines Argon2id for memory-hard key derivation from the master password, HKDF-SHA256 to derive a clean symmetric key, and AES-256-GCM for authenticated encryption that detects tampering
.
To balance security with daily usability, the tool supports a temporary 5-minute unlock session via wjd unlock, instant locking via wjd lock, and clipboard copying with automatic timed clearing
.
---
Architecture
     ┌─────────────────────────────────────────────────────────────────────────┐
     │                         GitHub Repo (Private)                           │
     │  wjd_pass/ (cli.py, crypto.py, generator.py, storage.py)                │
     │  pyproject.toml · requirements.txt · README.md · .gitignore             │
     └─────────────────────────────────────────────────────────────────────────┘
                                          ▲
                                          │ git push (source code only — no secrets)
                                          │
     ┌─────────────────────────────────────────────────────────────────────────┐
     │                      WSL / Local Machine (Runtime)                      │
     │                                                                         │
     │  [wjd unlock] ──▶ Master Password ──▶ Argon2id + HKDF-SHA256           │
     │                                              │                          │
     │                                              ▼                          │
     │                                 ~/.wjd_pass/session.json (5m TTL)       │
     │                                              │                          │
     │  [wjd add/get/rm/list] ──▶ AES-256-GCM ──────┴──▶ ~/.wjd_pass/vault.enc│
     └─────────────────────────────────────────────────────────────────────────┘
Project Structure
     wjd_pass/crypto.py: Implements Argon2id with a random per-vault salt, followed by HKDF-SHA256 and AES-256-GCM with a random per-save nonce and MAGIC header bound as Associated Authenticated Data (AAD).

wjd_pass/generator.py: Generates cryptographically secure random passwords using Python's secrets module (CSPRNG) with a default length of 24 characters.

wjd_pass/storage.py: Handles reading and writing vault.enc atomically (tempfile + fsync + os.replace) with restricted permissions (0600 for files, 0700 for the directory where supported), and manages the session.json TTL.

wjd_pass/cli.py: Provides the terminal welcome banner with live status (LOCKED / UNLOCKED), clipboard copying with auto-clear timer, and hidden password input via getpass.

.gitignore: Excludes *.enc, *.vault, __pycache__/, *.py[cod], .env, and .venv/ to prevent accidental leaks when pushing to GitHub

Command,Function,Security Note
wjd,Display welcome banner and vault/session status,Does not unlock the vault or print secrets
wjd init,Initialize a new vault and set the Master Password,No recovery exists if the Master Password is forgotten
wjd unlock,Open a temporary session (default: 5 minutes),Creates session.json with restricted permissions
wjd lock,Close the active session and delete session.json,Recommended immediately after finishing
wjd add <name> -u <user>,Add or update an entry with auto-generated or manual password,Encrypts the entire payload on save
wjd get <name>,Print username and copy password to clipboard,Avoids exposing passwords in terminal history
wjd rm <name>,Delete a saved entry after confirmation,Re-encrypts and saves the vault atomically
wjd list,List saved service names only,Never prints passwords
wjd gen,Generate a strong password and copy to clipboard,Does not save to the vault
