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

## Why wjd password?

- **One fast native binary.** The CLI, vault engine, password generator, extension builder, and browser native messaging host all live in `wjd`.
- **Strong authenticated encryption.** Argon2id derives a master key; HKDF-SHA256 separates encryption and authentication subkeys; AES-256-GCM encrypts and authenticates the vault with a fresh random nonce on every write.
- **Timed unlock sessions.** `wjd unlock --ttl 5` caches derived subkeys for 5 minutes (default) in a private session file. Expired or malformed sessions are deleted immediately, and `wjd lock` securely wipes the session.
- **Secrets stay out of argv and shell history.** Master passwords and manual entry passwords are read with hidden prompts (`rpassword`) or from stdin for automation; they are never accepted as positional flags or logged.
- **Safe clipboard use.** `wjd get <name>` copies with `arboard` and schedules a detached clearer process. The clipboard is cleared after 20 seconds (configurable) **only if it still contains the copied secret**, verified by SHA-256 digest.
- **Useful vault features.** Password/passphrase generation, tags, notes, URL metadata, password history (last 5), strength scoring, weak/reused/stale audit, encrypted timestamped backups, legacy vault migration, and atomic rekey with rollback verification.
- **Browser extension for real use.** A shared Manifest V3 codebase builds separate Chromium (Chrome, Chromium, Edge, Brave) and Firefox variants. The popup shows live vault status, matches entries to the current tab's origin (scheme, host ignoring a leading `www.`, and non-default port), copies with auto-clear, and performs autofill only after an explicit click. The extension uses no browser storage and no network APIs.
- **Hardened local bridge.** The native host validates the calling extension origin/ID independently of the browser manifest, enforces a 1 MiB frame limit, validates every field, and never prompts for or stores the master password.

---

## Installation

### Quick install

Clone the repository, then run the installer for your platform:

```sh
git clone https://github.com/abdullh-alshref/wjd-password.git
cd wjd-password
```

| Platform | Command | Installed binary | Administrator rights? |
| --- | --- | --- | --- |
| Linux / macOS | `./install.sh` | `~/.local/bin/wjd` | No — never uses `sudo` |
| Windows | `powershell -ExecutionPolicy Bypass -File .\install.ps1` | `%LOCALAPPDATA%\wjd-password\bin\wjd.exe` | No — writes only to your user account |

After installation, open a new terminal (or PowerShell window) and run `wjd --version` to confirm it is on your PATH.

### Requirements

- Rust 1.80 or newer with Cargo (install from [rustup.rs](https://rustup.rs)).
- Linux, macOS, or Windows.
- On Linux, clipboard support uses the system clipboard backend (`arboard`); a headless machine may report the clipboard as unavailable and `wjd doctor` treats that as a warning, not a failure.

### Linux / macOS — no sudo

```sh
git clone https://github.com/abdullh-alshref/wjd-password.git
cd wjd-password
./install.sh
```

`install.sh` is POSIX `sh`, builds the optimized release binary, installs it to `~/.local/bin/wjd` (override with `WJD_INSTALL_DIR`), checks for common clipboard helpers (`pbcopy`/`pbpaste` on macOS; `wl-copy`/`wl-paste` for Wayland or `xclip`/`xsel` for X11 on Linux), and adds `~/.local/bin` to your shell startup file with a guarded, idempotent PATH block. Clipboard checks are informational and never fail a headless install. It never uses `sudo`. Open a new terminal afterward.

Manual alternative:

```sh
cargo build --release --locked
install -m 0755 target/release/wjd ~/.local/bin/wjd
```

### Windows — no admin

```powershell
git clone https://github.com/abdullh-alshref/wjd-password.git
cd wjd-password
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

`install.ps1` checks for Rust/Cargo, builds the release binary, installs `wjd.exe` to `%LOCALAPPDATA%\wjd-password\bin\wjd.exe` (override with `-InstallDir`), and adds that directory to the **user** PATH while preserving existing entries. It needs no administrator rights. Open a new PowerShell window afterward.

### First run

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

The extension popup matches the CLI's dark theme. It shows live vault status, lists saved entries matching the active tab's origin (scheme, host ignoring a leading `www.`, and non-default port), supports one-click copy of username/password with a 20-second clipboard clear, and performs autofill only after an explicit user click on a matching site. The extension declares a strict CSP (`connect-src 'none'`, `script-src 'self'`), uses no `chrome.storage`/`browser.storage`, no network APIs, and no `innerHTML`; DOM content is created safely with `textContent`.

### Load the browser extension (Chrome, Edge, Brave, Firefox)

Prerequisite: `wjd` is installed and you have created a vault with `wjd init`.

1. **Register the native bridge and generate the extension folders.**
   ```sh
   wjd unlock --ttl 10           # the native host uses this active session; it never asks for the master password
   wjd browser install           # installs native host manifests and writes ~/.wjd_pass/extension/chrome and firefox
   ```
   `wjd browser install` supports Chrome, Chromium, Edge, Brave, and Firefox by default. To select browsers explicitly:
   ```sh
   wjd browser install --browser chrome --browser firefox
   wjd browser install --all
   wjd browser status --all
   ```

2. **Load the extension in a Chromium browser (Chrome, Edge, Brave, or Chromium).**
   1. Open `chrome://extensions` (Edge: `edge://extensions`; Brave: `brave://extensions`).
   2. Turn on **Developer mode**.
   3. Click **Load unpacked** and select the `chrome` folder:
      - Linux/macOS: `~/.wjd_pass/extension/chrome`
      - Windows: `%USERPROFILE%\.wjd_pass\extension\chrome`
   4. Confirm the extension ID is `ndnoafheckiaomaloghjfafjaaaefjjj`. Do not remove or replace `key` in `manifest.json`.

3. **Load the extension in Firefox.**
   1. Open `about:debugging#/runtime/this-firefox`.
   2. Click **Load Temporary Add-on…** and select `manifest.json` inside the `firefox` folder:
      - Linux/macOS: `~/.wjd_pass/extension/firefox/manifest.json`
      - Windows: `%USERPROFILE%\.wjd_pass\extension\firefox\manifest.json`
   3. Temporary add-ons last until Firefox restarts; load it again afterward if needed.

4. **Check the popup.** Pin/show the wjd extension in your browser toolbar, open it, and click **Refresh**. It should show the unlocked vault status and any saved logins matching the current site. Autofill only happens after an explicit click.

To load the extension in multiple browsers, repeat the steps for each browser. Rerun `wjd browser install` if you move or rebuild the `wjd` binary, then reload the extension.

The native host manifests generated by `wjd browser install` use these per-user locations:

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
- Errors: `{ok:false,code,message}` where `code` is one of `invalid_request`, `locked`, `not_initialized`, `not_found`, `conflict`, `protocol_error`, `vault_error`, `internal_error`. Error messages never contain passwords.
- Input bounds: service ≤ 256 chars, username ≤ 1024, password ≤ 4096, URL ≤ 2048; URLs must be `http://` or `https://`; service names reject control characters.
- Caller validation (defense in depth):
  - **Chromium:** first argument must be exactly `chrome-extension://ndnoafheckiaomaloghjfafjaaaefjjj` (optional trailing `/`); any remaining arguments must be `--parent-window=...`.
  - **Firefox:** exactly two arguments — an absolute path whose basename is `com.wjd.password.json` or `com.wjd.password.firefox.json`, and the add-on ID `wjd-password@abdullh-alshref.github.io`.
  - Empty arguments, unknown extension IDs, `moz-extension://` origins on Chromium, and `http(s)://` origins are rejected with exit code 1 and no stdout output.
- Request and response JSON containing secrets is zeroized after processing; only `get` responses carry a password.

### Troubleshooting the bridge

- **"Native host not reachable"**: rerun `wjd browser install`, confirm the installed extension folder is the generated `chrome/` or `firefox/` build, and reload the extension. In Chromium, confirm the extension ID is `ndnoafheckiaomaloghjfafjaaaefjjj`.
- **"Vault is locked"**: run `wjd unlock --ttl 5` in a terminal, then press **Refresh** in the popup. The native host intentionally has no master-password prompt.
- **"The saved URL does not match this site"**: autofill requires the entry URL and active tab URL to share the same origin (scheme, host ignoring a leading `www.`, and non-default port), and re-checks the page origin before filling.
- **Firefox says "background.service_worker is not supported"**: use the generated `firefox/` build (it uses `background.scripts`), not the Chromium build.
- **Firefox temporary add-on disappears after restart**: reload `manifest.json` from `~/.wjd_pass/extension/firefox` via `about:debugging`.
- **`wjd doctor` reports permissions too open**: fix with `chmod 700 ~/.wjd_pass && chmod 600 ~/.wjd_pass/vault.enc ~/.wjd_pass/session.json`, or on Windows let `wjd` recreate/restrict the files with user-only ACLs.

---

## Development and testing

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release --locked
```

The test suite covers:

- Argon2id/HKDF/AES-GCM round-trips, wrong password rejection, key separation, random salt/nonce generation, header/ciphertext tamper detection, and legacy `WJD1` opening.
- Session creation, expiry deletion, corrupt session cleanup, clipboard digest matching, secure file permissions, backup creation, history capping, and rekey rollback verification.
- Generator bias checks/flags, passphrase generation from the 2048-word list, strength scoring, and master-password validation.
- Native messaging framing (length limits, truncation, invalid JSON), origin validation for Chromium/Firefox, protocol commands/errors, conflict handling, secret-free list responses, and secret wiping.
- Extension build transforms for Chromium vs. Firefox, pinned extension ID derivation, manifest allow-lists, CSP/network/storage restrictions, and browser manifest installation/status/uninstall.
- End-to-end CLI tests in an isolated temporary `WJD_HOME`: banner/NO_COLOR/narrow-width behavior, init/add/get/list/edit/rm, generation, audit, backup, doctor, session expiry, lock, and rekey.
- `install.sh` is POSIX `sh` and can be syntax-checked with `sh -n install.sh`.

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
src/platform.rs             private permissions, atomic writes, secure unlink, wordlist
src/clipboard.rs            arboard clipboard copy and digest-verified auto-clear
src/ui.rs                   theme, banner, status pills, tables
src/browser.rs              browser paths, native host install/status/uninstall
src/native_host.rs          native messaging framing, origin checks, protocol
src/extension_assets.rs     embedded extension source and browser builds
src/wordlist.txt            2048-word BIP-39 English wordlist
extension/                  shared Manifest V3 extension source
tests/integration.rs        end-to-end CLI, native host, and browser tests
install.sh                  POSIX no-sudo installer (~/.local/bin)
install.ps1                 Windows no-admin installer (%LOCALAPPDATA%)
README.md                   this document
```

---

## Uninstall

> **Warning:** deleting your vault or its backups is permanent. Save any passwords you still need before removing `~/.wjd_pass`.

1. **Remove the browser bridge and extension.** First unregister the native host manifests:
   ```sh
   wjd browser uninstall --all
   ```
   Then open each browser's extensions page and remove the wjd extension (for Firefox temporary add-ons, remove it from `about:debugging` or restart Firefox).

2. **Lock any active session** (optional, clears the session file immediately):
   ```sh
   wjd lock
   ```

3. **Delete the installed binary.**
   - Linux/macOS: `rm -f ~/.local/bin/wjd` (or the directory you passed as `WJD_INSTALL_DIR`).
   - Windows PowerShell: `Remove-Item -Recurse -Force "$env:LOCALAPPDATA\wjd-password"` (or the folder you passed as `-InstallDir`).

4. **Remove the PATH entry.**
   - Linux/macOS: delete the block between `# >>> wjd password >>>` and `# <<< wjd password <<<` from your shell startup file (`~/.bashrc`, `~/.zshrc`, `~/.profile`, or fish `config.fish`).
   - Windows: open **Settings → System → About → Advanced system settings → Environment Variables**, edit your **User** variable `Path`, and remove `%LOCALAPPDATA%\wjd-password\bin`. No administrator rights are required.

5. **Delete local vault data** only if you have backups and no longer need the vault:
   - Linux/macOS: `rm -rf ~/.wjd_pass`
   - Windows PowerShell: `Remove-Item -Recurse -Force "$env:USERPROFILE\.wjd_pass"`

   This removes the encrypted vault, session file, encrypted backups, generated extension folders, and native host files. If you used custom `WJD_HOME`/`-InstallDir` paths, remove those too.

6. **Optional:** delete the cloned repository folder (`wjd-password/`) if you no longer need the source.

---

## Author

**Abdullah Shaker** — [https://github.com/abdullh-alshref](https://github.com/abdullh-alshref)

Built with Rust, Argon2id, HKDF-SHA256, and AES-256-GCM. Local by design.
