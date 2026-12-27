# wjd password

> A fast, local, zero-knowledge password manager in a single Rust binary — with a dark CLI banner, timed unlock sessions, safe clipboard handling, and a Manifest V3 browser extension bridge.

```text
╭──────────────────────────────────────────────────────────────────────────╮
│ ◆ wjd password  v0.5.0                                                   │
│ Local zero-knowledge password manager · by Abdullah Shaker               │
│ GitHub  https://github.com/abdullh-alshref                               │
│                                                                          │
│ Crypto  Argon2id · HKDF-SHA256 · AES-256-GCM · Rust                      │
│ Status  ● LOCKED                                                         │
├──────────────────────────────────────────────────────────────────────────┤
│ init              Create a new encrypted vault                           │
│ unlock [--ttl N]  Unlock a timed session (minutes)                       │
│ lock              Lock vault and wipe the session                        │
│ status            Show vault and session status                          │
│ doctor            Check permissions, clipboard, bridge                   │
│ add <name>        Add or update an entry (--gen)                         │
│ get <name>        Retrieve entry; copy password safely                   │
│ list [query]      List matching accounts (no secrets)                    │
│ edit <name>       Update metadata or rotate password                     │
│ rm <name>         Delete an entry safely                                 │
│ gen               Generate passwords or passphrases                      │
│ audit             Find weak, reused, or stale passwords                  │
│ backup            Create an encrypted vault backup                       │
│ rekey             Change master password atomically                      │
│ browser install   Register the native messaging bridge                   │
├──────────────────────────────────────────────────────────────────────────┤
│ Quick start  wjd init → wjd add github --gen → wjd get github → wjd lock │
│ Help         wjd --help                                                  │
╰──────────────────────────────────────────────────────────────────────────╯
```

- **Author:** Abdullah Shaker — [github.com/abdullh-alshref](https://github.com/abdullh-alshref)
- **License:** MIT
- **Version:** 0.5.0
- **Privacy:** strictly local. No telemetry, no cloud sync, no network calls, no background updates.

---

## **Install in 1 Command (No Rust Required)**

No Rust, Cargo, Python, build tools, Administrator/sudo prompts, or manual PATH edits. The installer auto-detects your OS and architecture, downloads the latest release binary and browser extension packages, and **verifies every SHA-256 checksum before extracting or installing anything**.

### Windows (PowerShell)

```powershell
powershell -ExecutionPolicy Bypass -c "irm https://raw.githubusercontent.com/abdullh-alshref/wjd-password/main/install.ps1 | iex"
```

Installs `wjd.exe` to `%LOCALAPPDATA%\wjd-password\bin\wjd.exe` and the browser extension to `%LOCALAPPDATA%\wjd-password\extension\{chrome,firefox}`. Adds only the per-user PATH entry in `HKCU\Environment` and registers the native messaging host automatically. No Administrator rights are needed.

### Linux / macOS

```sh
curl -fsSL https://raw.githubusercontent.com/abdullh-alshref/wjd-password/main/install.sh | sh
```

Installs `wjd` to `~/.local/bin/wjd` and the browser extension to `~/.local/share/wjd-password/extension/{chrome,firefox}`. Updates your shell startup file with an idempotent PATH block and registers the native messaging host automatically. Never uses `sudo`.

Open a new terminal / PowerShell window afterward and run `wjd --version` to confirm.

---

## Connect Browser Extension (3 Steps)

The installer already places the extension folders and registers the native bridge. If you move the binary or want to refresh manifests, rerun `wjd browser install`.

1. **Create and unlock your vault.**

   ```sh
   wjd init
   wjd add github --gen
   wjd unlock --ttl 10
   ```

2. **Register the local browser bridge.**

   ```sh
   wjd browser install
   ```

   This writes/refreshes the native messaging manifests for Chrome, Chromium, Edge, Brave, and Firefox using the current `wjd` binary path. It never asks for or stores your master password.

3. **Load the unpacked extension in your browser(s).**
   - **Chromium (Chrome, Chromium, Edge, Brave):** open `chrome://extensions` (Edge: `edge://extensions`, Brave: `brave://extensions`), enable **Developer mode**, click **Load unpacked**, and select:
     - Linux/macOS: `~/.local/share/wjd-password/extension/chrome`
     - Windows: `%LOCALAPPDATA%\wjd-password\extension\chrome`
     - Confirm the extension ID is `ndnoafheckiaomaloghjfafjaaaefjjj`.
   - **Firefox:** open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on…**, and select:
     - Linux/macOS: `~/.local/share/wjd-password/extension/firefox/manifest.json`
     - Windows: `%LOCALAPPDATA%\wjd-password\extension\firefox\manifest.json`

Open the extension popup and click **Refresh**; it shows live vault status and matches saved logins to the current site's origin. Autofill happens only after an explicit click on a matching origin.

---

## Security & Integrity

- **SHA-256 integrity gate:** `install.sh` and `install.ps1` download the release's `checksums.txt` and verify the SHA-256 digest of the CLI archive and both extension packages before extracting or installing. Any missing entry, malformed digest, or mismatch aborts immediately.
- **Zero telemetry:** `wjd`, the native messaging host, and the extension send no analytics, crash reports, or usage data and make no background network calls. Network access is used only by the installers to fetch release files (and by Cargo for source builds).
- **Clean uninstall:** `uninstall.sh` / `uninstall.ps1` remove the binary, installed extension, generated extension builds, native messaging manifests/registry entries, and PATH entry. Your encrypted vault, session, and backups are kept unless you explicitly pass `--purge-vault` (PowerShell also accepts `-PurgeVault`).

---

## Why wjd password?

- **One fast native binary.** The CLI, vault engine, password generator, extension builder, and browser native messaging host all live in `wjd`.
- **Strong authenticated encryption.** Argon2id derives a master key; HKDF-SHA256 separates encryption and authentication subkeys; AES-256-GCM encrypts and authenticates the vault with a fresh random nonce on every write.
- **Timed unlock sessions.** `wjd unlock --ttl 5` caches derived subkeys for 5 minutes (default) in a private session file. Expired or malformed sessions are deleted immediately, and `wjd lock` securely wipes the session.
- **Secrets stay out of argv and shell history.** Master passwords and manual entry passwords are read with hidden prompts (`rpassword`) or from stdin for automation; they are never accepted as positional flags or logged.
- **Safe clipboard use.** `wjd get <name>` copies with `arboard` and schedules a detached clearer process. The clipboard is cleared after 20 seconds (configurable) **only if it still contains the copied secret**, verified by SHA-256 digest.
- **Useful vault features.** Password/passphrase generation, tags, notes, URL metadata, password history (last 5), strength scoring, weak/reused/stale audit, encrypted timestamped backups, legacy vault migration, and atomic rekey with rollback verification.
- **Browser extension for real use.** A shared Manifest V3 codebase builds separate Chromium (Chrome, Chromium, Edge, Brave) and Firefox variants. The popup shows live vault status, matches entries to the current tab's origin (scheme, host ignoring a leading `www.`, and non-default port), copies with auto-clear, and performs autofill only after an explicit click. The extension uses no browser storage and no network APIs.
- **Hardened local bridge.** The native host validates the calling extension origin/ID independently of the browser manifest, enforces a 1 MiB frame limit, validates every field, and never prompts for or stores the master password.
- **Windows console safe.** `wjd` enables Windows Virtual Terminal processing in Rust at startup and falls back to plain text when unavailable or when `NO_COLOR` is set, so raw `←[36m` escape codes are never printed.

---

## First run

```sh
wjd init                      # create the encrypted vault (hidden master prompt)
wjd add github --gen          # generate + save a 24-character password
wjd get github                # copy the password with auto-clear
wjd list                      # view saved accounts (no secrets)
wjd status                    # show vault format, KDF, and session state
wjd doctor                    # verify permissions, vault, clipboard, bridge
wjd lock                      # wipe the timed session immediately
```

`wjd init` requires a master password of at least 12 characters with reasonable strength; common patterns such as `password1234` are rejected. There is no recovery mechanism for a forgotten master password — keep encrypted backups and remember your master password.

---

## Command reference

Run `wjd` with no arguments for the live status banner, or `wjd --help` for full flag help.

| Command | Description |
| --- | --- |
| `wjd` | Print the styled banner with live vault status (`NOT INITIALIZED`, `LOCKED`, `UNLOCKED (Xm Ys left)`). Respects `NO_COLOR` and narrow terminals. |
| `wjd init` | Create a new vault at `~/.wjd_pass/vault.enc`. Prompts twice for the master password. Refuses to overwrite an existing vault. |
| `wjd unlock [--ttl <minutes>]` | Verify the master password and create a timed session (default **5 minutes**, range 1–1440). |
| `wjd lock` | Overwrite and remove the session file immediately. |
| `wjd status [--json]` | Show vault path, format, KDF parameters, size, session state, and entry count if unlocked. |
| `wjd doctor` | Audit data directory/file permissions, vault header and KDF strength, session hygiene, clipboard availability, browser bridge, and the embedded passphrase wordlist. Exits non-zero on critical issues. |
| `wjd add <name> [-u <username>] [--url <url>]` | Add or update an entry. Generates a password by default. Supports `--gen`, `--manual`, `--keep-password`, `--force`, `--notes`, `--tag`, `--tags`, `--no-copy`, and generator flags (`--length`, `--no-symbols`, `--no-digits`, `--no-upper`, `--no-lower`, `--avoid-ambiguous`, `--words`, `--passphrase`, `--separator`, `--capitalize`). |
| `wjd get <name> [--copy] [--show]` | Show entry details and copy the password (clears in 20s). `--show` prints the password in the terminal instead; `--copy` also copies when combined with `--show`. `--field username\|password\|url\|notes\|tags` prints one raw value for scripting. |
| `wjd list [query]` (alias `ls`) | List accounts with name, username, strength, tags, and update time. Filters case-insensitively across name, username, URL, notes, and tags. Options: `--tag`, `--sort name\|updated\|created\|strength`, `--reverse`, `-v/--verbose`, `--json`. |
| `wjd edit <name>` (alias `update`) | Update metadata (`-u/--username`, `--url`, `--notes`, `-t/--tag`, `--tags`, `--clear-tags`) or rotate the password (`--generate`, `--manual`, generator flags). Old passwords go to capped history. `--no-copy` prints the new password instead of copying. |
| `wjd rm <name>` (aliases `remove`, `delete`) | Delete an entry. Prompts on a TTY; `-y/--yes` skips confirmation for scripts. |
| `wjd gen [--length N] [--words N] [--no-symbols]` | Generate passwords (default length 24) or Diceware-style passphrases (default 5 words, min 3, max 32; 11 bits/word from the embedded 2048-word BIP-39 list). Supports `-n/--count 1..100`, `--passphrase`, `--separator`, `--capitalize`, `--no-copy`, and the character-class flags above. |
| `wjd audit [--days N] [--json]` | Report weak passwords, reused passwords, and passwords unchanged for more than `N` days (default 90). |
| `wjd backup [--dir <dir>]` | Copy the encrypted vault to `~/.wjd_pass/backups/vault-YYYYMMDD-HHMMSS.enc` (or a custom directory), mode `0600`. Backups remain encrypted. |
| `wjd rekey` | Change the master password and re-encrypt with fresh Argon2id salt/parameters in an atomic, verified write. Restores the previous vault on verification failure and clears the session. |
| `wjd browser install [selection]` | Build extension folders and register native messaging manifests. Defaults to all supported browsers. Supports `--all`, repeatable `--browser chrome\|chromium\|edge\|brave\|firefox\|all`, and `--chrome` `--chromium` `--edge` `--brave` `--firefox` shortcuts. Alias: `wjd bridge install`. |
| `wjd browser status [selection]` | Show extension builds, extension IDs, executable path, and per-browser manifest status. |
| `wjd browser uninstall [selection]` | Remove native host manifests (and Windows HKCU registry entries) for the selected browsers. |
| `wjd browser build --output <dir>` | Write portable `chrome/` and `firefox/` extension builds to the chosen directory (default `dist`). |
| `wjd native-host` | Speak the browser native messaging protocol on stdin/stdout. Browsers invoke `wjd` with origin arguments directly; this is an internal/debug entry point. |

### Environment variables

| Variable | Purpose |
| --- | --- |
| `WJD_HOME` | Override the data directory (default `~/.wjd_pass`). Useful for tests and portable setups. |
| `WJD_VAULT_PATH` | Override the vault file path. |
| `WJD_SESSION_PATH` | Override the session file path. |
| `WJD_BACKUP_DIR` | Override the default backup directory. |
| `WJD_CLIPBOARD_TTL` | Clipboard auto-clear delay in seconds (default 20; `0` disables clearing). |
| `NO_COLOR` | Disable ANSI colors when set to a non-empty value. |
| `COLUMNS` | Override terminal width detection for the banner (useful for scripts/tests). |
| `WJD_INSTALL_DIR` | Override the binary install directory used by `install.sh` / `uninstall.sh`. |
| `WJD_EXTENSION_DIR` | Override the extension install directory used by `install.sh` / `uninstall.sh`. |
| `CARGO_TARGET_DIR` | Respected when installing/building from source (`--from-source`). |

### Non-interactive input

Master passwords and `--manual` passwords are **never** accepted as command arguments. When stdin is a TTY, `wjd` uses hidden prompts via `rpassword`. When stdin is piped (for scripts and tests), it reads the password from stdin lines instead:

```sh
printf '%s\n%s\n' "$MASTER" "$MASTER" | wjd init
printf '%s\n' "$MASTER" | wjd unlock --ttl 10
```

---

## Security model and storage

### Security at a glance

- **Local-only and zero-knowledge.** Your vault stays on your computer under `~/.wjd_pass/`. Nothing is uploaded, synced, or backed up to a server.
- **No telemetry or network calls.** The CLI, native bridge, and browser extension send no usage data, analytics, or crash reports. The extension has no network APIs and no access to `chrome.storage`/`browser.storage`. There is no background updater.
- **Argon2id KDF.** Your master password is turned into a key with Argon2id (64 MiB memory, 3 iterations, parallelism 2 by default), making offline guessing expensive.
- **HKDF-SHA256 key separation.** Independent encryption and authentication subkeys are derived from the Argon2id output so one key is never reused for two purposes.
- **AES-256-GCM authenticated encryption.** Every save uses a fresh random 96-bit nonce and authenticates the header plus ciphertext, so tampering is detected before plaintext is accepted.
- **`zeroize` memory hygiene.** Passwords, derived keys, decrypted vault buffers, session keys, and clipboard digests are overwritten in memory when no longer needed (best effort, subject to OS/allocator copies).

### Data directory

Default location: `~/.wjd_pass/` (`%USERPROFILE%\.wjd_pass\` on Windows).

| Path | Permissions | Contents |
| --- | --- | --- |
| `~/.wjd_pass/` | `0700` POSIX / user-only ACL on Windows | All local vault data. |
| `~/.wjd_pass/vault.enc` | `0600` | Encrypted vault. |
| `~/.wjd_pass/session.json` | `0600` | Timed session with derived subkeys only. |
| `~/.wjd_pass/backups/` | `0700` | Timestamped encrypted copies of `vault.enc`. |
| `~/.wjd_pass/extension/` | — | Built `chrome/` and `firefox/` extension folders. |
| `~/.wjd_pass/native_host/` | — | Windows native host manifest files (registered in HKCU). |

Writes are atomic: data is written to a unique private temporary file with mode `0600`, flushed and `fsync`ed, then renamed into place. Secret files are overwritten with zeros before deletion where practical; Windows ACL restrictions use `icacls` for the current user.

Installer locations:

| Platform | Binary | Extension packages |
| --- | --- | --- |
| Linux/macOS | `~/.local/bin/wjd` | `~/.local/share/wjd-password/extension/{chrome,firefox}` |
| Windows | `%LOCALAPPDATA%\wjd-password\bin\wjd.exe` | `%LOCALAPPDATA%\wjd-password\extension\{chrome,firefox}` |

### Cryptography

- **KDF:** Argon2id with strong defaults — memory **65,536 KiB (64 MiB)**, time cost **3**, parallelism **2**. Parameters are stored in the vault header and validated on load (bounds: memory up to 4 GiB, time cost 1–64, parallelism 1–16).
- **Subkey separation:** HKDF-SHA256 derives independent 256-bit encryption and authentication keys from the Argon2id output with domain-separated labels:
  - `wjd-password/v2/encryption`
  - `wjd-password/v2/authentication`
- **Encryption:** AES-256-GCM with a unique random 96-bit nonce for every vault write. The complete 56-byte header is authenticated as AAD, so tampering with KDF parameters, salt, nonce, or key ID fails authentication (or parameter validation) before any plaintext is accepted.
- **Key ID:** `HMAC-SHA256(auth_key, "wjd-password/v2/key-id")[..8]` is stored in the header and checked in constant time to reject the wrong key/session early.
- **Memory hygiene:** `zeroize` is used for passwords, derived keys, decrypted vault buffers, session keys, and clipboard child-process digests. Best-effort zeroization cannot control every copy inside the OS or allocator, but avoids lingering secrets in owned buffers.
- **Format version:** vault schema version 3 in plaintext; history capped at the last 5 passwords.

### `WJD2` vault header (56 bytes)

```text
offset  size  field
0       4     magic "WJD2"
4       1     kdf_id (1 = Argon2id)
5       1     flags
6       1     salt_len (16)
7       1     nonce_len (12)
8       4     m_cost (u32 LE, KiB)
12      4     t_cost (u32 LE)
16      4     p_cost (u32 LE)
20      8     key_id
28      16    salt
44      12    nonce
56      ...   AES-256-GCM ciphertext + 16-byte tag
```

Legacy Python `WJD1` vaults are readable and are transparently upgraded to `WJD2` with default Argon2id parameters on the next successful password unlock. Back up any legacy vault before migrating, and run `wjd doctor` after migration.

### Timed sessions

`wjd unlock --ttl <minutes>` verifies the master password and writes `session.json` containing only the derived encryption/authentication subkeys and an expiry timestamp — never the master password or vault plaintext. Every command that needs the vault loads the session, checks expiry, and immediately overwrites + deletes an expired, malformed, or mismatched session. The browser native host never prompts for the master password; it only uses an active, unexpired session.

### Clipboard

`wjd get`, `wjd add`, `wjd edit` (on rotation), and `wjd gen` copy passwords with `arboard`. When copying, `wjd` spawns a detached copy of itself (`wjd __clipboard-clear --delay <secs>`) and sends the SHA-256 digest of the secret over the child's stdin (never in argv or environment). After the delay, the child reads the clipboard and clears it only if the current text still has the same digest. Default delay is 20 seconds; set `WJD_CLIPBOARD_TTL=0` to disable auto-clear. If no clipboard backend is available (for example over SSH), use `wjd get <name> --show` or `--field password`; `wjd doctor` reports this as a warning.

---

## Browser extension and native bridge

The extension source lives in [`extension/`](extension/) and is embedded into the `wjd` binary. `wjd browser install` writes two builds under `~/.wjd_pass/extension/`:

- `chrome/` — Manifest V3 with `background.service_worker` and the pinned public `key` that fixes the Chromium extension ID to **`ndnoafheckiaomaloghjfafjaaaefjjj`**.
- `firefox/` — Manifest V3 with `background.scripts` (`["compat.js", "background.js"]`), a stable Gecko add-on ID **`wjd-password@abdullh-alshref.github.io`**, and no Chromium-only `key`.

The installer also places the same verified builds in your per-user application data extension directory (`~/.local/share/wjd-password/extension` on Linux/macOS, `%LOCALAPPDATA%\wjd-password\extension` on Windows).

The extension popup matches the CLI's dark theme. It shows live vault status, lists saved entries matching the active tab's origin (scheme, host ignoring a leading `www.`, and non-default port), supports one-click copy of username/password with a 20-second native-host clipboard clear, and performs autofill only after an explicit user click on a matching site. The manifest requests only `nativeMessaging`, `activeTab`, `scripting`, and `clipboardWrite` — no broad host permissions and no always-on all-site content scripts; `content.js` is injected on demand after a user click. The extension declares a strict CSP (`connect-src 'none'`, `script-src 'self'`), uses no `chrome.storage`/`browser.storage`, no network APIs, and no `innerHTML`; DOM content is created safely with `textContent`.

### Native host manifests

| Platform | Chromium browsers | Firefox |
| --- | --- | --- |
| Linux | `~/.config/google-chrome/NativeMessagingHosts/com.wjd.password.json`, `~/.config/chromium/...`, `~/.config/microsoft-edge/...`, `~/.config/BraveSoftware/Brave-Browser/...` | `~/.mozilla/native-messaging-hosts/com.wjd.password.json` |
| macOS | `~/Library/Application Support/<Vendor>/<Browser>/NativeMessagingHosts/com.wjd.password.json` | `~/Library/Application Support/Mozilla/NativeMessagingHosts/com.wjd.password.json` |
| Windows | `%USERPROFILE%\.wjd_pass\native_host\com.wjd.password.json` registered under `HKCU\Software\<Browser>\NativeMessagingHosts\com.wjd.password` | `%USERPROFILE%\.wjd_pass\native_host\com.wjd.password.firefox.json` registered under `HKCU\Software\Mozilla\NativeMessagingHosts\com.wjd.password` |

Every manifest sets `"type": "stdio"` and points `"path"` at the current canonical `wjd` executable. Chromium manifests allow-list only `chrome-extension://ndnoafheckiaomaloghjfafjaaaefjjj/`; Firefox manifests allow-list only `wjd-password@abdullh-alshref.github.io`. If you move or rebuild `wjd` at a different path, rerun `wjd browser install` and reload the extension.

> **Security note:** the Chromium public key fixes the extension ID for unpacked loads and keeps the native host origin allow-list stable. The matching private key is not part of this repository and is not needed for local unpacked use. The browser manifest allow-list is backed by independent validation inside `wjd` itself.

### Native host protocol (for contributors and auditors)

- Transport: stdin/stdout; each message is a 4-byte little-endian unsigned length followed by UTF-8 JSON. Maximum frame size is **1 MiB**; zero-length, oversized, truncated, invalid-UTF-8/JSON frames produce a single `protocol_error` frame and close cleanly. Nothing except framed protocol messages is ever written to stdout.
- Commands:
  - `{"cmd":"status"}` → `{ok:true,initialized,locked,remaining_seconds}` plus `count` when unlocked.
  - `{"cmd":"list"}` → `{ok:true,items:[{name,username,url,tags,updated_at}]}` (never includes passwords).
  - `{"cmd":"get","service":"..."}` → `{ok:true,entry:{name,username,password,url}}` (requires an active session).
  - `{"cmd":"save","service":"...","username":"...","password":"...","url":"https://..."}` → `{ok:true,action:"saved"|"updated",service}`. If `service` is empty, it is derived from the URL hostname with a leading `www.` removed. Username conflicts on an existing service return `conflict`; password changes push the previous password into capped history.
  - `{"cmd":"schedule_clipboard_clear","digest":"<64 hex>","delay_secs":20}` → `{ok:true,scheduled:true,delay_secs}`. Validates the SHA-256 hex digest and a 1–120 second delay, then spawns the same detached digest-verified clearer used by the CLI; unrelated clipboard contents are never cleared.
- Errors: `{ok:false,code,message}` where `code` is one of `invalid_request`, `locked`, `not_initialized`, `not_found`, `conflict`, `protocol_error`, `vault_error`, `internal_error`. Error messages never contain passwords.
- Input bounds: service ≤ 256 chars (including URL-derived services), username ≤ 1024, password ≤ 4096, URL ≤ 2048; clipboard digest exactly 64 hex chars and delay 1–120 seconds; URLs must be `http://` or `https://`; service names reject control characters.
- Caller validation (defense in depth):
  - **Chromium:** first argument must be exactly `chrome-extension://ndnoafheckiaomaloghjfafjaaaefjjj` (optional trailing `/`); any remaining arguments must be `--parent-window=...`.
  - **Firefox:** exactly two arguments — an absolute path whose basename is `com.wjd.password.json` or `com.wjd.password.firefox.json`, and the add-on ID `wjd-password@abdullh-alshref.github.io`.
  - Empty arguments, unknown extension IDs, `moz-extension://` origins on Chromium, and `http(s)://` origins are rejected with exit code 1 and no stdout output.
- Request and response JSON containing passwords or clipboard digests is zeroized after processing; only `get` responses carry a password.

### Troubleshooting the bridge

- **"Native host not reachable"**: rerun `wjd browser install`, confirm the installed extension folder is the generated `chrome/` or `firefox/` build, and reload the extension. In Chromium, confirm the extension ID is `ndnoafheckiaomaloghjfafjaaaefjjj`.
- **"Vault is locked"**: run `wjd unlock --ttl 5` in a terminal, then press **Refresh** in the popup. The native host intentionally has no master-password prompt.
- **"The saved URL does not match this site"**: autofill requires the entry URL and active tab URL to share the same origin (scheme, host ignoring a leading `www.`, and non-default port), and re-checks the page origin before filling.
- **Firefox says "background.service_worker is not supported"**: use the generated `firefox/` build (it uses `background.scripts`), not the Chromium build.
- **Firefox temporary add-on disappears after restart**: reload `manifest.json` from the `firefox` extension folder via `about:debugging`.
- **`wjd doctor` reports permissions too open**: fix with `chmod 700 ~/.wjd_pass && chmod 600 ~/.wjd_pass/vault.enc ~/.wjd_pass/session.json`, or on Windows let `wjd` recreate/restrict the files with user-only ACLs.

---

## Uninstall

You can uninstall cleanly without Administrator/sudo rights. The encrypted vault, session, and backups are **kept** unless you explicitly opt in to purge them.

### Linux / macOS

```sh
curl -fsSL https://raw.githubusercontent.com/abdullh-alshref/wjd-password/main/uninstall.sh | sh
```

To also delete the encrypted vault, session, and backups:

```sh
curl -fsSL https://raw.githubusercontent.com/abdullh-alshref/wjd-password/main/uninstall.sh | sh -s -- --purge-vault
```

Or run `sh uninstall.sh` from a clone of the repository.

### Windows (PowerShell)

```powershell
powershell -ExecutionPolicy Bypass -c "irm https://raw.githubusercontent.com/abdullh-alshref/wjd-password/main/uninstall.ps1 | iex"
```

To also delete the vault data directory, add `--purge-vault` / `-PurgeVault` when invoking `uninstall.ps1` directly:

```powershell
irm https://raw.githubusercontent.com/abdullh-alshref/wjd-password/main/uninstall.ps1 -OutFile "$env:TEMP\wjd-uninstall.ps1"
powershell -ExecutionPolicy Bypass -File "$env:TEMP\wjd-uninstall.ps1" --purge-vault
```

The uninstaller unregisters the native messaging host, removes the binary, installed extension packages, generated extension builds, and PATH entries.

> **Warning:** `--purge-vault` deletes `~/.wjd_pass` (`%USERPROFILE%\.wjd_pass` on Windows), including the encrypted vault and its backups. This is permanent. Save any passwords you still need first.

---

## Author

**Abdullah Shaker** — [https://github.com/abdullh-alshref](https://github.com/abdullh-alshref)

Built with Rust, Argon2id, HKDF-SHA256, and AES-256-GCM. Local by design.

<details>
<summary><strong>Developer / Build from Source</strong></summary>

### Requirements

- Rust 1.80 or newer with Cargo (install from [rustup.rs](https://rustup.rs)).
- Linux, macOS, or Windows.
- On Linux, clipboard support uses the system clipboard backend (`arboard`); a headless machine may report the clipboard as unavailable and `wjd doctor` treats that as a warning, not a failure.

### Build from a source checkout

```sh
git clone https://github.com/abdullh-alshref/wjd-password.git
cd wjd-password

# Install the release binary + extension from source (no sudo/admin), respecting CARGO_TARGET_DIR:
./install.sh --from-source

# On Windows PowerShell:
powershell -ExecutionPolicy Bypass -File .\install.ps1 --from-source
```

Or build and test directly:

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release --locked

# Package the browser extension builds locally:
cargo run --release --locked -- browser build --output dist
```

The installers only fall back to building from source when `--from-source` is passed or no prebuilt release binary exists for the current platform.

The test suite covers:

- Argon2id/HKDF/AES-GCM round-trips, wrong password rejection, key separation, random salt/nonce generation, header/ciphertext tamper detection, and legacy `WJD1` opening.
- Session creation, expiry deletion, corrupt session cleanup, clipboard digest matching, native-host digest-validated clipboard clearing, secure file permissions, backup creation, history capping, and rekey rollback verification.
- Generator bias checks/flags, passphrase generation from the 2048-word list, strength scoring, and master-password validation.
- Native messaging framing (length limits, truncation, invalid JSON), origin validation for Chromium/Firefox, protocol commands/errors, URL-derived service bounds, conflict handling, secret/digest wiping, and content-script exception-safe password cleanup.
- Extension build transforms for Chromium vs. Firefox, pinned extension ID derivation, least-privilege manifest permissions (no broad host permissions or declarative content scripts), CSP/network/storage restrictions, and browser manifest installation/status/uninstall.
- End-to-end CLI tests in an isolated temporary `WJD_HOME`: banner/NO_COLOR/narrow-width behavior, init/add/get/list/edit/rm, generation, audit, backup, doctor, session expiry, lock, and rekey.
- `install.sh` is POSIX `sh` and can be syntax-checked with `sh -n install.sh` / `bash -n install.sh`.

Integration tests use `tempfile` directories and never touch your real `~/.wjd_pass`, browser profiles, or vaults.

### Project layout

```text
Cargo.toml / Cargo.lock     Rust crate and locked dependency graph
src/main.rs                 `wjd` binary entry point
src/lib.rs                  Library exports
src/cli.rs                  clap CLI, session-aware commands, prompts, output
src/crypto.rs               Argon2id + HKDF-SHA256 + AES-256-GCM, WJD1/WJD2 formats
src/storage.rs              vault schema, atomic save, sessions, backups, rekey
src/generator.rs            CSPRNG password/passphrase generator and strength
src/platform.rs             private permissions, atomic writes, secure unlink, wordlist, Windows VT
src/clipboard.rs            arboard clipboard copy and digest-verified auto-clear
src/ui.rs                   theme, banner, status pills, tables
src/browser.rs              browser paths, native host install/status/uninstall
src/native_host.rs          native messaging framing, origin checks, protocol
src/extension_assets.rs     embedded extension source and browser builds
src/wordlist.txt            2048-word BIP-39 English wordlist
extension/                  shared Manifest V3 extension source
tests/integration.rs        end-to-end CLI, native host, and browser tests
.github/workflows/release.yml  cross-platform release builds + checksums
install.sh / install.ps1    one-command installers (release download + SHA-256 verification)
uninstall.sh / uninstall.ps1  clean per-user uninstallers
README.md                   this document
```

</details>
