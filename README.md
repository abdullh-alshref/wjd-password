# wjd password

[![Version](https://img.shields.io/badge/version-v0.6.1-0f241b?style=flat-square)](https://github.com/abdullh-alshref/wjd-password/releases)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-5c3a21?style=flat-square)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-MIT-0b0d0c?style=flat-square)](https://opensource.org/license/mit)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-0f241b?style=flat-square)](#quick-install)

**A fast, private password manager that lives on your computer — one small Rust binary, an encrypted vault only you can open, and a browser extension that never phones home.**

No account, no cloud, no telemetry, no subscription, and no background network calls. Your passwords and master password stay on your machine.

---

## Quick Install

Prebuilt, standalone releases for Windows, Linux, and macOS. **No Rust, Cargo, compilers, Python, or admin/sudo rights required.**

**Windows (PowerShell):**

```powershell
powershell -ExecutionPolicy Bypass -c "irm https://raw.githubusercontent.com/abdullh-alshref/wjd-password/main/install.ps1 | iex"
```

**Linux:**

```sh
curl -fsSL https://raw.githubusercontent.com/abdullh-alshref/wjd-password/main/install.sh | sh
```

**macOS:**

```sh
curl -fsSL https://raw.githubusercontent.com/abdullh-alshref/wjd-password/main/install.sh | sh
```

Each installer downloads the matching prebuilt archive and `checksums.txt`, verifies SHA-256 before extracting anything, installs per-user without `sudo`/Administrator, adds `wjd` to your user `PATH`, installs the bundled browser extension and offline guide assets, and registers the native messaging bridge.

---

## Think of it like a fireproof safe in your house

`wjd password` is a heavy safe that sits on your computer. Your **master password** is the only key. Every saved login is written on a slip of paper inside the safe, scrambled so nobody can read it without that key.

- The **browser extension** is like a trusted assistant who stays in the room. It can fetch one slip only after you ask, and only for the website you are actually on.
- The safe stays in your house. There is no company server, no backup in the cloud, and no way for us to open it for you.
- If you forget the master password, the safe stays locked forever. That is the price of nobody else being able to open it — so keep a backup and remember your master password.

```text
Your master password  ──►  Argon2id (slow, memory-hard)  ──►  separate keys
                                                                  │
Saved logins ──►  AES-256-GCM encrypted vault  ◄──────────────────┘
                              │
                     local file, mode 0600
```

---

## Install details

The Quick Install one-liners fetch a **self-contained prebuilt release archive** for your platform — no Rust, Cargo, compilers, Python, or build tools are needed. The archive already includes the binary, both browser extension builds, offline guide assets, `README.md`, and `LICENSE`.

What the installer does:

1. Detects OS and architecture (including Apple Silicon and macOS Rosetta). On Linux x86_64 it prefers the static `musl` build so the binary runs cleanly across glibc and musl distributions (Ubuntu/Debian, Fedora, Arch, openSUSE, Alpine, etc.); it falls back to the glibc `gnu` build only if the `musl` asset is absent for a release.
2. Downloads `checksums.txt` and the matching standalone archive, verifies the archive's SHA-256 **before** extraction (fail closed), and validates every archive member against a strict allowlist.
3. Installs `wjd` per-user without `sudo` or Administrator rights, updates your user `PATH` idempotently, installs the bundled extension/guide assets, and registers the native messaging bridge.
4. Opens the offline quick-start guide once on a fresh install (skip with `--no-open` or `WJD_NO_GUIDE=1`; headless/SSH/root sessions print the local path instead).

Default locations:

| Platform | Binary | Extension + guide assets |
| --- | --- | --- |
| Linux / macOS | `~/.local/bin/wjd` | `~/.local/share/wjd-password/{extension/chrome,extension/firefox,guide.html,...}` |
| Windows | `%LOCALAPPDATA%\wjd\wjd.exe` | `%LOCALAPPDATA%\wjd\{extension\chrome,extension\firefox,guide.html,...}` |

Each standalone release archive contains:

- `wjd` / `wjd.exe`
- `extension/chrome/` and `extension/firefox/` (complete Manifest V3 builds)
- `guide.html`, `guide.css`, `guide.js`, and `icons/` (offline quick-start guide)
- `README.md` and `LICENSE`

Open a new terminal / PowerShell window and check that it worked:

```sh
wjd --version
```

> Windows: the archive is a single `.zip`. `install.ps1` validates every entry against a strict allowlist, rejects traversal, duplicate, or unsafe entries, extracts cleanly into `%LOCALAPPDATA%\wjd`, and updates the user `PATH` without admin rights.

---

## Your first 60 seconds

Run these in order. Every command prints clear results, and master passwords are always typed at hidden prompts — never as command-line arguments.

1. **Create your vault** — prompts twice for a strong master password (at least 12 characters; common passwords are rejected). A fresh `wjd init` also opens the offline guide once; add `--no-open` if you prefer to skip it.

   ```sh
   wjd init
   ```

2. **Add your first login and generate a strong password** — stores it encrypted and copies it safely to the clipboard when a clipboard is available.

   ```sh
   wjd add github --gen
   ```

3. **Retrieve it** — copies the password to the clipboard with a 20-second auto-clear (only if the clipboard still holds that password). Use `--show` to print it on screen instead, or `--field password` for scripts.

   ```sh
   wjd get github
   ```

4. **Unlock a timed session** — lets commands and the browser extension work without re-typing your master password until the timer expires. The session stores only derived keys, never your master password.

   ```sh
   wjd unlock --ttl 5
   ```

5. **Lock when you are done** — wipes and removes the session file immediately.

   ```sh
   wjd lock
   ```

6. **Check your setup** — verifies file permissions, vault format, KDF strength, clipboard support, browser bridge, and embedded assets.

   ```sh
   wjd doctor
   ```

Useful extras: `wjd list` shows accounts without secrets, `wjd backup` creates an encrypted backup, `wjd audit` finds weak/reused/stale passwords, and `wjd --help` lists every option.

<details>
<summary><strong>What the terminal dashboard looks like</strong></summary>

```text
┌──────────────────────────────────────────────────────────────────────────┐
│  WJD  password   v0.6.1                                                  │
│ Zero-knowledge password manager · by Abdullah Shaker                     │
│ Build  x86_64-unknown-linux-gnu                                          │
│ Repo   https://github.com/abdullh-alshref/wjd-password                   │
│                                                                          │
│ Crypto ARGON2ID • HKDF-SHA256 • AES-256-GCM • ZEROIZE                    │
├──────────────────────────────────────────────────────────────────────────┤
│ Status    ● LOCKED                                                       │
│ Format    WJD2                                                           │
│ Clipboard wl-copy                                                        │
│ Storage   dir 0700 · vault 0600                                          │
├──────────────────────────────────────────────────────────────────────────┤
│  VAULT                                                                   │
│   init              Create a new encrypted vault                         │
│   unlock [--ttl N]  Unlock a timed session (minutes)                     │
│   lock              Lock vault and wipe the session                      │
│   status            Show vault and session status                        │
│                                                                          │
│  SECRETS                                                                 │
│   add <name>        Add or update an entry (--gen)                       │
│   get <name>        Retrieve entry; copy password safely                 │
│   list [query]      List matching accounts (no secrets)                  │
│   edit <name>       Update metadata or rotate password                   │
│   rm <name>         Delete an entry safely                               │
│   gen               Generate passwords or passphrases                    │
│                                                                          │
│  SECURITY                                                                │
│   audit             Find weak, reused, or stale passwords                │
│   backup            Create an encrypted vault backup                     │
│   rekey             Change master password atomically                    │
│   doctor            Check permissions, clipboard, bridge                 │
│                                                                          │
│  BRIDGE                                                                  │
│   browser install   Register the native messaging bridge                 │
├──────────────────────────────────────────────────────────────────────────┤
│  GET STARTED                                                             │
│ 01 wjd init  →  02 wjd add <name> --gen  →  03 wjd get <name>            │
│ Help   wjd --help                                                        │
└──────────────────────────────────────────────────────────────────────────┘
```

It adapts to narrow terminals and supports `NO_COLOR` and piped output.

</details>

---

## Browser extension setup

The extension is an optional helper for filling and copying credentials in your browser. It never stores passwords and never has network access. The installer already built it and registered the local bridge; these steps load the folder in your browser.

1. **Make sure the vault exists and the bridge is registered.**

   ```sh
   wjd init
   wjd unlock --ttl 10
   wjd browser install
   ```

   `wjd browser install` writes the local native-messaging manifests for Chrome, Chromium, Edge, Brave, and Firefox, and prints the exact extension folders to select. If you move the `wjd` binary, rerun this command.

2. **Load the extension.**
   - **Chrome / Chromium / Edge / Brave:** open `chrome://extensions` (Edge: `edge://extensions`, Brave: `brave://extensions`), enable **Developer mode**, click **Load unpacked**, and select the `chrome` folder printed by `wjd browser install` (or the installer's extension folder: `~/.local/share/wjd-password/extension/chrome` on Linux/macOS, `%LOCALAPPDATA%\wjd\extension\chrome` on Windows).
   - **Firefox:** open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on**, and select `manifest.json` in the printed `firefox` folder (or the installer's extension folder).

   The Chromium build has the stable extension ID `ndnoafheckiaomaloghjfafjaaaefjjj`.

3. **Use it.** Open the extension popup to see live vault status and accounts matching the current website. Autofill runs only after you explicitly click, and only when the saved URL matches the page origin. If you see "Vault is locked", run `wjd unlock --ttl 5` in a terminal and refresh the popup.

### Offline quick-start guide

The same local guide is available in three places and works with no internet connection:

- The browser extension opens its bundled `guide.html` tab once when newly installed (`runtime.onInstalled`, reason `install` — not on updates or restarts).
- The installer installs the packaged guide assets (`guide.html`, `guide.css`, `guide.js`, `icons/`) and opens it once on a fresh install; a fresh `wjd init` also opens the guide once. Skip with `--no-open` or `WJD_NO_GUIDE=1`; in headless, SSH, root/Administrator, or non-GUI sessions the local path is printed instead of launching a browser.
- A marker file (`~/.wjd_pass/.guide_shown`) keeps it quiet on later runs. The packaged guide lives at `~/.local/share/wjd-password/guide.html` (`%LOCALAPPDATA%\wjd\guide.html` on Windows); `wjd init` also materializes a standalone copy at `~/.wjd_pass/guide/guide.html`. Both extension builds include `guide.html`, `guide.css`, and `guide.js`.

The guide is fully self-contained: no CDN, remote fonts, remote scripts, inline JavaScript, or storage APIs.

---

## How your secrets are protected (in plain English)

- **Your master password is never stored.** It is stretched with **Argon2id** (64 MiB memory, 3 passes, 2 lanes by default). That makes guessing expensive even if someone copies your vault file.
- **One key never does two jobs.** **HKDF-SHA256** splits the stretched key into separate encryption and authentication subkeys.
- **The vault is sealed, not just scrambled.** **AES-256-GCM** encrypts and authenticates every save with a fresh random nonce. Tampering with the header or encrypted data is detected before any plaintext is accepted.
- **Secrets are cleaned up from memory.** Passwords, derived keys, decrypted vault buffers, and clipboard digests are wrapped in `zeroize` types and overwritten when no longer needed.
- **Private files stay private.** On Linux/macOS the data directory is `0700` and vault/session/backup files are `0600`; Windows files get a user-only ACL. Writes use a temporary file, flush and fsync, then an atomic rename.
- **Sessions expire.** `wjd unlock --ttl N` stores only derived keys and an expiry time in a private session file. Expired or malformed sessions are zeroed and removed; `wjd lock` wipes it immediately.
- **The clipboard is handled carefully.** Copying uses local clipboard tools (`wl-copy`, `xclip`, `xsel`, `pbcopy`, Windows PowerShell, or `arboard` fallback). A detached helper receives only a SHA-256 digest over stdin and clears the clipboard after 20 seconds only if the secret is still unchanged. Passwords never appear in argv or environment variables.
- **The browser bridge is least-privilege.** The extension asks only for `nativeMessaging`, `activeTab`, `scripting`, and `clipboardWrite`. It has no storage permission, no broad host permission, no content script running on every page, and no network APIs. Autofill re-checks the extension sender, top-level frame, and site origin before and after reading a credential.
- **Nothing leaves your computer.** No telemetry, analytics, crash reporting, sync, remote fonts, CDN assets, or background updates. The only network activity is the installer downloading release files (and Cargo when building from source).

<details>
<summary><strong>Technical crypto and protocol details (for security engineers)</strong></summary>

### Cryptography and vault format

- **KDF:** Argon2id, defaults memory **65,536 KiB (64 MiB)**, time cost **3**, parallelism **2**. Stored header parameters are validated on load (bounds: memory up to 4 GiB, time cost 1–64, parallelism 1–16); weak KDF parameters are flagged by `wjd doctor`. Legacy `WJD1` vaults are upgraded to `WJD2` only after an explicit successful password unlock.
- **Subkey separation:** HKDF-SHA256 derives independent 256-bit keys with labels `wjd-password/v2/encryption` and `wjd-password/v2/authentication`.
- **Encryption:** AES-256-GCM with a unique random 96-bit nonce per seal. The full 56-byte WJD2 header is bound as AAD; legacy WJD1 authenticates its magic as AAD.
- **Key ID:** `HMAC-SHA256(auth_key, "wjd-password/v2/key-id")[..8]`, checked in constant time to reject the wrong key/session early.
- **Vault schema:** version 3 in plaintext; per-entry password history is capped at the last 5 and zeroized on drop.
- **Memory hygiene:** `Zeroizing` wrappers cover master/manual passwords, derived keys, decrypted buffers, serialized vault plaintext, history values, and native-host request/response secrets and digests. Best-effort zeroization cannot control every copy inside the OS or allocator.

`WJD2` vault header (56 bytes, little-endian integers):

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

### Files, permissions, and sessions

- Private directories are created/checked as `0700`; private files as `0600`. Symlink targets and unsafe paths are rejected. Writes use a unique `create_new` temporary file in the target directory, `flush` + `sync_all`, permissions/ACL applied before rename, then atomic `rename` and parent-directory fsync on Unix.
- On Windows, `wjd` applies a user-only ACL via `icacls` and `wjd doctor` reports ACL diagnostics. `WJD2` files remain ordinary local files.
- Session files (`session.json`) contain only derived encryption/authentication subkeys and an expiry timestamp, bounded at 16 KiB. Expired, malformed, or oversized sessions are overwritten and conditionally unlinked by inode/content identity; a concurrently replaced session file is never deleted.
- Backup (`wjd backup`) copies the encrypted vault into a `0700` directory as a `0600` collision-proof timestamped file. `wjd rekey` verifies the new blob decrypts to identical plaintext before accepting it and restores the previous blob on failure.
- Input validation bounds entry names (128 chars), usernames, URLs, notes, tags, separators, and native request fields; control characters are rejected. Missing entries offer typo suggestions.

### Native messaging bridge

- Transport is stdin/stdout with a 4-byte little-endian length prefix and UTF-8 JSON, capped at **1 MiB** per frame. Zero-length, oversized, truncated, or invalid frames return one `protocol_error` frame and close cleanly.
- Commands are allow-listed: `status`, `list`, `get`, `save`, and `schedule_clipboard_clear`. Every command accepts only its documented fields with type/length/range checks; errors are sanitized and never echo passwords or unexpected input.
- Chromium callers must present `chrome-extension://ndnoafheckiaomaloghjfafjaaaefjjj` (optional trailing slash); Firefox callers must pass exactly the canonical manifest path with basename `com.wjd.password.json`/`com.wjd.password.firefox.json` and add-on ID `wjd-password@abdullh-alshref.github.io`. Unexpected origins/frames are rejected before any vault access.
- `get` requires an active session and returns a credential only to the validated extension; response/request objects are wiped after forwarding. Clipboard clearing accepts only a 64-hex SHA-256 digest and a 1–120 second delay and clears only a matching clipboard value. The native host never prompts for or stores the master password.
- Native messaging manifests point at the canonical `wjd` executable; Chromium manifests allow only the pinned extension origin and Firefox manifests allow only the add-on ID.

### Extension security

- Manifest V3 permissions: `nativeMessaging`, `activeTab`, `scripting`, `clipboardWrite`. No `storage`, host permissions, optional permissions, declarative content scripts, web-accessible resources, or external connections.
- Strict CSP: `default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; connect-src 'none'; img-src 'self'; style-src 'self'; font-src 'self'`.
- Shared source is embedded in the `wjd` binary and built into Chromium (`background.service_worker`, pinned public key) and Firefox (`background.scripts`, stable Gecko ID). All icons and guide assets are local; no remote URLs, inline scripts/styles, `eval`, `innerHTML`, storage APIs, cookies, `fetch`, or XHR exist in extension source.
- The popup and content script validate message schemas, extension sender ID, top-level frame, and site origin (scheme + host ignoring leading `www.` + non-default port). Autofill targets only the active top-level frame (`frameId: 0`).
- First install opens the bundled offline guide once; updates/restarts do not reopen it. The page has no inline script or remote assets and shares the extension CSP.

### Supply chain and verification

- Release `checksums.txt` contains SHA-256 hashes for every standalone platform archive (Linux gnu + static musl, Windows x86_64, macOS x86_64/arm64) and both extension zips. `install.sh`/`install.ps1` fail closed on missing, malformed, duplicate, or mismatched checksum entries, verify the archive before extraction, and enforce a strict archive-member allowlist (regular files only, no traversal, absolute paths, duplicates, or unexpected entries).
- Tag releases build `wjd` with `cargo build --release --locked --target ...` for all five targets (including `x86_64-unknown-linux-musl`, verified to have no dynamic `INTERP` segment), reuse cached Rust artifacts, materialize the extension builds once, and assemble standalone archives containing the binary, both extension builds, guide assets, `README.md`, and `LICENSE`. The release job re-verifies exact archive member sets and extension contents, regenerates and verifies `sha256sum -c checksums.txt`, and uses `contents: read` globally with `contents: write` only on the publishing job.
- The repository test suite covers crypto round-trips/tamper detection, `zeroize` history, permissions/atomic writes/symlink safety, session expiry, clipboard digest matching, native protocol framing/origin/schema bounds, extension CSP/manifests, offline guide assets, installer/archive/workflow contracts, and end-to-end CLI lifecycles.

</details>

---

## Where your data lives

Default vault location: `~/.wjd_pass/` (`%USERPROFILE%\.wjd_pass\` on Windows).

| Path | Permissions | Contents |
| --- | --- | --- |
| `~/.wjd_pass/` | `0700` / user ACL | All local vault data. |
| `~/.wjd_pass/vault.enc` | `0600` | Encrypted vault. |
| `~/.wjd_pass/session.json` | `0600` | Timed session with derived subkeys + expiry only (deleted on expiry/lock). |
| `~/.wjd_pass/backups/` | `0700` | Timestamped encrypted copies of `vault.enc`. |
| `~/.wjd_pass/guide/` + `.guide_shown` | `0700` dir / `0600` marker | Offline quick-start guide copy and first-run marker. |
| `~/.wjd_pass/extension/` | — | Extension builds created by `wjd browser install`. |
| `~/.local/share/wjd-password/` | — | Installed standalone assets: `extension/{chrome,firefox}`, `guide.html` + assets, README, LICENSE. |
| `~/.wjd_pass/native_host/` | — | Windows native host manifests. |

Environment overrides: `WJD_HOME`, `WJD_VAULT_PATH`, `WJD_SESSION_PATH`, `WJD_BACKUP_DIR`, `WJD_CLIPBOARD_TTL`, `NO_COLOR`, `COLUMNS`, `WJD_NO_GUIDE`. Installers also honor `WJD_INSTALL_DIR`, `WJD_EXTENSION_DIR`, and `CARGO_TARGET_DIR` (source builds).

### Command cheat sheet

| Command | What it does |
| --- | --- |
| `wjd` | Styled dashboard with live vault state, TTL, format, clipboard, and storage diagnostics. |
| `wjd init [--no-open]` | Create the vault (or skip opening the offline guide). |
| `wjd add <name> [--gen\|--manual]` | Add or update an entry; generate a 24-character password by default. |
| `wjd get <name> [--show\|--field <field>]` | Copy a password with auto-clear, or print one field for scripting. |
| `wjd list [query]` | Search accounts without revealing secrets. |
| `wjd edit <name>` | Update metadata or rotate a password (old values go into capped history). |
| `wjd rm <name>` | Delete an entry safely. |
| `wjd gen` | Generate passwords or Diceware-style passphrases. |
| `wjd unlock [--ttl N]` / `wjd lock` | Start a timed session (1–1440 min, default 5) / wipe it immediately. |
| `wjd status [--json\|--compact]` | Vault/session status; `--compact` is path-free and color-free. |
| `wjd audit [--days N]` | Find weak, reused, or stale passwords. |
| `wjd backup [--dir <dir>]` | Create an encrypted backup. |
| `wjd rekey` | Change the master password atomically with verification and rollback. |
| `wjd doctor` | Check permissions, KDF, clipboard, bridge, and embedded assets. |
| `wjd browser install\|status\|uninstall\|build` | Manage the browser bridge and extension builds. |
| `wjd shell-init bash` | Print an opt-in Bash prompt timer snippet. |

Run `wjd --help` or `wjd <command> --help` for full flags and aliases.

---

## FAQ

**Can I use it completely offline?**
Yes. After installation, creating, opening, editing, backing up, and using the vault and browser extension all happen locally with no network connection. The offline guide is bundled. Only the installer (or Cargo when building from source) downloads anything.

**Do I need Rust or Cargo installed?**
No. The installers download prebuilt standalone archives that contain the compiled binary plus extension, guide, license, and README assets. Rust/Cargo is only needed if you choose to build the project from source.

**Does the browser extension ever see or transmit my master password?**
No. You type your master password only in the terminal prompt. The extension and native host exchange session-scoped requests over local stdin/stdout pipes; the master password is never sent to the extension, stored in the extension, or transmitted over a network. The extension cannot prompt for or recover your master password.

**What if I forget my master password?**
There is no recovery backdoor, reset email, or escrow key. Without the master password the vault cannot be decrypted — by you or anyone else. Keep your master password safe and make regular encrypted backups with `wjd backup`.

**Where are my backups? Is it safe to copy them?**
`wjd backup` writes encrypted copies under `~/.wjd_pass/backups/`. They remain encrypted with your master password, so storing a copy elsewhere is safe as long as your master password stays strong and secret. Losing both the vault and backups means losing the passwords.

**Why didn't the clipboard clear or copy on my server?**
Clipboard access needs a graphical session and a supported local tool (`wl-copy`, `xclip`, `xsel`, `pbcopy`, Windows PowerShell, or a working `arboard` backend). In headless/SSH sessions, use `wjd get <name> --show` or `--field password`. `wjd doctor` reports clipboard availability.

**The extension says "Native host not reachable" or "Vault is locked".**
Run `wjd browser install` (if you moved the binary), reload the extension, then run `wjd unlock --ttl 5` in a terminal and refresh the popup. `wjd doctor` checks the bridge and permissions. Firefox needs the generated `firefox` build, not the Chromium build, and temporary add-ons must be reloaded after a browser restart.

**What if someone else uses my computer or malware runs as my user?**
The vault is encrypted at rest, but an unlocked session and a logged-in user can be abused. Lock with `wjd lock` when you step away, set a short session TTL, and keep your operating system updated. No local password manager can protect against a fully compromised running session.

**Which platforms have prebuilt releases?**
Linux x86_64 (static musl preferred, glibc gnu fallback), Windows x86_64, and macOS x86_64/arm64. On Apple Silicon running under Rosetta, the installer picks the native arm64 build. Prebuilt archives are standalone, so end users never need Rust or Cargo; other targets can be built from source with Rust 1.80+.

**How do I opt out of the guide opening automatically?**
Use `wjd init --no-open` / installer `--no-open`, or set `WJD_NO_GUIDE=1`. The local guide path is still printed if needed. Existing markers also keep repeated runs quiet.

**Is there a browser-store package, or only direct installation?**
Direct releases build unpacked extension folders locally from the verified binary; the native messaging bridge requires a local `wjd` executable either way. The extension source in `extension/` is plain, auditable JavaScript/HTML/CSS with only the four least-privilege permissions and a strict offline CSP, so the same build can be reviewed for a browser store listing if desired. The uninstallers remove the per-user binary, extension files, bridge manifests, and PATH entry, keeping the encrypted vault unless `--purge-vault` is passed.

---

## Uninstall

The uninstallers remove the binary, extension files, native messaging manifests, and PATH entry without Administrator/sudo rights. Your encrypted vault, session, and backups are **kept** unless you explicitly ask to purge them.

Linux / macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/abdullh-alshref/wjd-password/main/uninstall.sh | sh
```

To also delete the vault and backups permanently:

```sh
curl -fsSL https://raw.githubusercontent.com/abdullh-alshref/wjd-password/main/uninstall.sh | sh -s -- --purge-vault
```

Windows:

```powershell
powershell -ExecutionPolicy Bypass -c "irm https://raw.githubusercontent.com/abdullh-alshref/wjd-password/main/uninstall.ps1 | iex"
```

> **Warning:** `--purge-vault` / `-PurgeVault` deletes `~/.wjd_pass` (`%USERPROFILE%\.wjd_pass` on Windows), including the encrypted vault and all backups. Save anything you still need first.

---

## Author and license

**Abdullah Shaker** — [github.com/abdullh-alshref](https://github.com/abdullh-alshref)

MIT licensed. Built with Rust, Argon2id, HKDF-SHA256, AES-256-GCM, and a local Manifest V3 browser extension. Local by design.

<details>
<summary><strong>Developer / build from source</strong></summary>

### Requirements

- Rust 1.80 or newer with Cargo ([rustup.rs](https://rustup.rs)).
- Linux, macOS, or Windows.

### Build and test

```sh
git clone https://github.com/abdullh-alshref/wjd-password.git
cd wjd-password

cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release --locked

# Package extension folders locally:
cargo run --release --locked -- browser build --output dist
```

### Project layout

```text
Cargo.toml / Cargo.lock       Rust crate and locked dependency graph
LICENSE                       MIT license (bundled in standalone archives)
src/main.rs                   `wjd` binary entry point
src/lib.rs                    Library exports
src/cli.rs                    clap CLI, session-aware commands, prompts, output
src/crypto.rs                 Argon2id + HKDF-SHA256 + AES-256-GCM, WJD1/WJD2 formats
src/storage.rs                vault schema, atomic save, sessions, backups, rekey
src/generator.rs              CSPRNG password/passphrase generator and strength
src/platform.rs               private permissions, atomic writes, secure unlink, wordlist, Windows VT
src/clipboard.rs              clipboard backends and digest-verified auto-clear
src/ui.rs                     brand palette theme, banner, status pills, tables
src/guide.rs                  first-run offline guide delivery and safe opener
src/browser.rs                browser paths, native host install/status/uninstall
src/native_host.rs            native messaging framing, origin checks, protocol
src/extension_assets.rs       embedded extension source/icons/guide and browser builds
src/wordlist.txt              2048-word BIP-39 English wordlist
shell/wjd-prompt.bash         opt-in Bash prompt integration (printed by shell-init)
extension/                    shared Manifest V3 source: popup, background, content, compat
extension/guide.*             offline quick-start guide HTML/CSS/JS
extension/icons/              geometric seal SVG + 16/32/48/128 px PNG icons
scripts/generate_icons.py     offline deterministic icon generator (fixed output paths)
tests/integration.rs          end-to-end CLI, native host, and browser tests
tests/release_assets.rs       installer, guide, and release workflow contracts
.github/workflows/release.yml cross-platform cached builds + verified checksums
install.sh / install.ps1      zero-dependency prebuilt archive installers (checksum verified, bundled assets)
uninstall.sh / uninstall.ps1  clean per-user uninstallers
```

`tests/` uses temporary directories and never touches your real `~/.wjd_pass`, browser profiles, or vaults.

</details>
