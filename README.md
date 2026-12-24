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
- **Cross-browser extension:** local Manifest V3 builds for Chrome, Chromium, Edge, Brave, and Firefox with login-form save prompts, a popup site list with clickable URLs and autofill, a built-in password generator tab (length 12–64, character classes, ambiguous-character avoidance, live strength/entropy, copy with auto-clear, autofill into signup/password fields, save to the encrypted vault), and a native messaging host that only reads or writes an unlocked vault.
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
| Browser bridge | Chromium and Firefox native messaging over local stdin/stdout (no localhost port or network requests); separate Chromium/Firefox manifests allow only the pinned Chromium origin or Firefox add-on ID; native host independently validates its caller arguments; vault must be unlocked for list/get/save; extension uses no browser storage or network APIs and a strict CSP |
| Memory handling | Best-effort clearing of intermediate Argon2 output, session serialization buffers, CLI master-password temporaries, and native-host/extension request/response secrets where the platform allows; no secret logging |
| Repository hygiene | `.gitignore` excludes `*.enc`, `.venv/`, build artifacts, caches, and env files |

The master password is never stored. If you lose it, the vault cannot be recovered.

## Security Model

`wjd password` is a local, zero-knowledge vault: the master password and derived keys are never stored in the encrypted vault, and there is no sync, telemetry, or network service. That protects vault **confidentiality at rest** only if your master password is strong and your device is trustworthy.

- **Vault theft (offline guessing):** Anyone who obtains `~/.wjd_pass/vault.enc` (or an exported/backed-up copy) can copy it and attempt offline password guesses indefinitely. Argon2id (`t=3`, `m=65536 KiB`, `p=2`) makes guessing expensive, but it cannot stop a weak or reused master password. Use a long, unique master password or passphrase, and keep backups encrypted and offline.
- **Unlocked session window:** While a timed session is active, the derived key is stored base64-encoded in `~/.wjd_pass/session.json` (mode `0600`) until it expires or `wjd lock` runs. Malware or another process running as your OS user can read that file or the decrypted vault in memory. Use `wjd lock` when finished and keep session TTLs short. The extension native host only operates while a session is unlocked and never receives or stores the master password.
- **Browser and OS compromise:** A compromised operating system, browser profile, other extension with broad host permissions, malicious page script, or keylogger can capture credentials as they are typed, autofilled, or copied. The extension reduces exposure (no browser storage/network APIs, strict CSP, top-level `http(s)` content script only, unlocked-only native host, best-effort memory wiping), but it cannot defend against a compromised browser or OS. Clipboard contents are readable by local apps while present; auto-clear is best-effort and may not run if the popup/tab closes or browser policy blocks clipboard access.
- **Extension trust:** Only load the extension built from this repository. The Chromium build is pinned by its public key/extension ID and the Firefox build by its add-on ID; anyone who edits extension source or loads a different unpacked extension controls its behavior. Unpacked developer extensions are not store-reviewed or signed.
- **Not a hardware vault:** Python and JavaScript cannot guarantee secure erasure from RAM, swap, crash dumps, or clipboard history; best-effort clearing is limited. For high-risk threat models use full-disk encryption, a locked-down OS, and hardware-backed authentication.
- **No recovery:** If you forget the master password, the vault cannot be recovered.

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

## Browser Extension (Chrome, Chromium, Edge, Brave, Firefox)

The extension's shared source lives in `wjd_pass/browser_extension/`. A build step produces two browser-specific folders from that source:

| Build folder | Browsers | Manifest background | Extension identity |
| :--- | :--- | :--- | :--- |
| `chrome/` | Chrome, Chromium, Edge, Brave | `background.service_worker` + pinned public `key` | `ndnoafheckiaomaloghjfafjaaaefjjj` |
| `firefox/` | Firefox 109+ | `background.scripts` (`compat.js`, `background.js`) + `browser_specific_settings.gecko.id` | `wjd-password@abdullh-alshref.github.io` |

Firefox does not enable `background.service_worker` for unpacked Manifest V3 extensions, so the Firefox build uses `background.scripts` instead; this avoids the `background.service_worker is currently disabled. Add background.scripts.` error. `wjd browser build --output dist` creates the portable `dist/chrome` and `dist/firefox` folders, and `wjd browser install` builds them automatically under `~/.wjd_pass/extension/` (`%USERPROFILE%\.wjd_pass\extension\` on Windows).

The extension talks to a Python native messaging host over the browser's local stdin/stdout pipe — no localhost HTTP server, no open port, and no network requests. The host only reads or writes the encrypted vault file at `~/.wjd_pass/vault.enc`.

**Features**

- **Password generator tab:** length 12–64, uppercase/lowercase/numbers/symbols toggles, avoid ambiguous characters (`I`, `l`, `1`, `O`, `0`, `o`, …), live strength and entropy-bits indicator, **Copy** with a 20-second best-effort clipboard auto-clear, **Autofill** into the current site's signup/password field(s), and **Save to Vault** directly into the encrypted wjd vault.
- Detects visible login forms on top-level `http://` and `https://` pages and shows a save prompt after you submit/sign in. Saving stores the page URL, username, and password directly in the encrypted wjd vault.
- The popup lists saved sites with a clickable URL that opens the login page in a new tab and an **Autofill** button that fills the username and password into the current page's login form.
- Listing, reading, and saving credentials all require an active unlocked session (`wjd unlock`). If the vault is locked or the session expires, the extension shows an unlock hint and refuses the operation.
- Generated passwords use Web Crypto `crypto.getRandomValues` with rejection sampling (never `Math.random`). Secrets are never placed in browser storage (`chrome.storage`, `browser.storage`, `localStorage`, `sessionStorage`, `indexedDB`, cookies), network APIs, or logs. Pending save prompts live only in background memory for up to 60 seconds to survive a login navigation and are cleared when answered or when the worker suspends. Autofill fetches one entry on demand and passes it directly to the page's content script; the background stores only a clipboard-clear timer, never the copied secret.
- The native host manifests allow only the pinned Chromium origin or the Firefox add-on ID. The native host also validates its caller arguments strictly: Chromium must pass exactly `chrome-extension://ndnoafheckiaomaloghjfafjaaaefjjj/` (optionally with `--parent-window=...`), and Firefox must pass an absolute native-host manifest path plus the exact add-on ID `wjd-password@abdullh-alshref.github.io`. Missing or different origins/IDs are rejected.
- Extension pages run under a strict CSP (`default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; connect-src 'none'`) with no inline scripts or inline event handlers, and the popup/background/content scripts use a small `compat.js` adapter so the same code runs on both `chrome.*` callbacks and Firefox's promise-based `browser.*` APIs.

### Installation

Finish the Python installation above and initialize the vault with `wjd init` if you have not already. Run the setup commands in the same virtual environment where `wjd` is installed.

1. **Install the native messaging host and build the extension folders:**

   ```bash
   source .venv/bin/activate          # Linux/macOS
   .\.venv\Scripts\Activate.ps1       # Windows PowerShell
   wjd browser install --browser all
   ```

   `--browser all` configures Chrome, Chromium, Edge, Brave, and Firefox. You can also select browsers individually, either with `--browser` or the convenience flags:

   ```bash
   wjd browser install --browser chrome
   wjd browser install --browser edge
   wjd browser install --browser brave
   wjd browser install --browser firefox
   wjd browser install --browser chromium
   # Equivalent convenience flags:
   wjd browser install --chrome --edge --brave --firefox
   # Build-only step (produces dist/chrome and dist/firefox):
   wjd browser build --output dist
   ```

   With no browser selection, `wjd browser install` auto-detects installed browser profile directories and falls back to Chrome. It writes the launcher `~/.wjd_pass/native_host/run_host.sh` (`%USERPROFILE%\.wjd_pass\native_host\run_host.bat` on Windows) and registers per-user native host manifests:

   **Linux manifest paths**
   - Chrome: `~/.config/google-chrome/NativeMessagingHosts/com.wjd.password.json`
   - Chromium: `~/.config/chromium/NativeMessagingHosts/com.wjd.password.json`
   - Edge: `~/.config/microsoft-edge/NativeMessagingHosts/com.wjd.password.json`
   - Brave: `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.wjd.password.json`
   - Firefox: `~/.mozilla/native-messaging-hosts/com.wjd.password.json`

   **macOS manifest paths**
   - Chrome: `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.wjd.password.json`
   - Chromium: `~/Library/Application Support/Chromium/NativeMessagingHosts/com.wjd.password.json`
   - Edge: `~/Library/Application Support/Microsoft Edge/NativeMessagingHosts/com.wjd.password.json`
   - Brave: `~/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.wjd.password.json`
   - Firefox: `~/Library/Application Support/Mozilla/NativeMessagingHosts/com.wjd.password.json`

   **Windows registry and manifest paths** (per-user `HKCU`; no administrator rights needed)
   - Chrome/Chromium/Edge/Brave share `%USERPROFILE%\.wjd_pass\native_host\com.wjd.password.json` and register at `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.wjd.password`, `HKCU\Software\Chromium\NativeMessagingHosts\com.wjd.password`, `HKCU\Software\Microsoft\Edge\NativeMessagingHosts\com.wjd.password`, and `HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.wjd.password` respectively.
   - Firefox uses a separate `%USERPROFILE%\.wjd_pass\native_host\com.wjd.password.firefox.json` (because it needs `allowed_extensions`) registered at `HKCU\Software\Mozilla\NativeMessagingHosts\com.wjd.password`.

   Native host manifests allow only the pinned Chromium origin `chrome-extension://ndnoafheckiaomaloghjfafjaaaefjjj/` for Chromium browsers or only `wjd-password@abdullh-alshref.github.io` for Firefox.

2. **Load the built extension folder for your browser.** Use the matching folder printed by `wjd browser install` (or the `dist/chrome` and `dist/firefox` folders from `wjd browser build --output dist`). On Linux/macOS the installed folders are `~/.wjd_pass/extension/chrome` and `~/.wjd_pass/extension/firefox`; on Windows they are `%USERPROFILE%\.wjd_pass\extension\chrome` and `%USERPROFILE%\.wjd_pass\extension\firefox`.

   - **Chrome:** open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select the `chrome` folder. Confirm the extension ID is `ndnoafheckiaomaloghjfafjaaaefjjj`.
   - **Chromium:** open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select the same `chrome` folder.
   - **Edge:** open `edge://extensions`, enable **Developer mode**, click **Load unpacked**, and select the `chrome` folder.
   - **Brave:** open `brave://extensions`, enable **Developer mode**, click **Load unpacked**, and select the `chrome` folder.
   - **Firefox:** open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on…**, and select `firefox/manifest.json` inside the installed `firefox` folder (or `dist/firefox/manifest.json`). Confirm the add-on ID is `wjd-password@abdullh-alshref.github.io`. Do **not** load the `chrome` folder or the source `wjd_pass/browser_extension/manifest.json` in Firefox — those contain the Chromium `background.service_worker` field and will fail with the service-worker error. Temporary add-ons are removed when Firefox closes; repeat this step after each Firefox restart, or package/sign the `firefox` folder for a permanent install.

   This UI flow is the same on Linux, macOS, and Windows; only the folder paths differ as shown above. `wjd browser status` prints the exact full paths and expected IDs.

3. **Unlock the vault** in a terminal before using the extension:

   ```bash
   wjd unlock -t 600
   ```

   Keep it unlocked while browsing, or rerun `wjd unlock` after it expires. `wjd lock` immediately disables browser reads/saves. The extension never asks for or stores the master password.

4. **Use it:**
   - Sign in to a website and confirm the **Save to wjd vault?** prompt to save the URL, username, and password.
   - Open the toolbar popup on the **Vault** tab to see saved sites, click a URL to open its login page, or click **Autofill** to fill the current page's login form.
   - Open the **Generate Strong Password** tab to create a password (12–64 chars, choose character classes / avoid ambiguous characters), review live strength and entropy, click **Copy** (clipboard clears after 20 seconds, best-effort), click **Autofill** to fill the current site's signup/password field, or fill in the service/username/URL and click **Save to Vault** to store it directly in the encrypted vault.

To remove the native host integration, run `wjd browser uninstall [--browser ...|--all]` and remove the extension from your browser (Chrome/Chromium/Edge/Brave extensions page or Firefox `about:debugging`).

### Browser Bridge Notes

- Run `wjd browser status` to check the built extension folders, extension IDs, installed browser manifests, launcher presence, and vault lock state.
- Only top-level `http://` and `https://` pages are handled; browser internal pages, extension pages, and forms inside iframes are not modified.
- The generator enforces length 12–64, requires at least one enabled character class, and guarantees at least one character from every enabled class. Ambiguous-character filtering matches the CLI's `--avoid-ambiguous` set.
- Saving from the browser uses the same entry schema as `wjd add`. Updating an existing service with the same username rotates the password and preserves its last 5 passwords in history; saving the same service name with a different username is rejected with a conflict message so another account is not overwritten (edit the service name in the prompt to save it separately).
- If you move/rebuild the virtual environment that runs `wjd`, rerun `wjd browser install`. After reloading the extension or reinstalling the host, reload the extension in the extensions page (or reload the temporary add-on in Firefox) and refresh already-open tabs so the content script is injected.
- The bridge never blocks the CLI: existing vaults, commands, and v1 compatibility are unchanged.

## Welcome Banner

The banner appears when running `wjd` without arguments and before `wjd --help`. It shows the tool name and version, the GitHub profile link, and the current vault/session status:

```text
╭────────────────────────────────────────────────────────────────────╮
│ wjd password  v0.4.0                                               │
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

### Browser Bridge

| Command | Description |
| :--- | :--- |
| `wjd browser install [--browser all\|chrome\|chromium\|edge\|brave\|firefox ...]` | Build extension folders under `~/.wjd_pass/extension/{chrome,firefox}` and install the native messaging launcher/manifests. Supports repeatable `--browser`, `--all`, and `--chrome`/`--edge`/`--brave`/`--firefox` flags (alias: `wjd bridge install`) |
| `wjd browser build [--output dist]` | Build only the portable `dist/chrome` and `dist/firefox` extension folders from the shared source |
| `wjd browser status [--browser ...]` | Show extension folder/IDs, manifest install state, launcher, and vault session status |
| `wjd browser uninstall [--browser ...]` | Remove native host manifests, launcher, and Windows registry entries |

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
| Built extension folders | `~/.wjd_pass/extension/{chrome,firefox}` | `~/.wjd_pass/extension/{chrome,firefox}` | `%USERPROFILE%\.wjd_pass\extension\{chrome,firefox}` |
| Native host launcher | `~/.wjd_pass/native_host/run_host.sh` | `~/.wjd_pass/native_host/run_host.sh` | `%USERPROFILE%\.wjd_pass\native_host\run_host.bat` |
| Native host registration | manifests under browser config `NativeMessagingHosts/` (Firefox: `~/.mozilla/native-messaging-hosts/`) | manifests under `~/Library/Application Support/.../NativeMessagingHosts/` (Firefox: `~/Library/Application Support/Mozilla/NativeMessagingHosts/`) | per-user `HKCU\Software\...\NativeMessagingHosts\com.wjd.password` registry values |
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
  extension_builder.py # Builds chrome/ and firefox/ Manifest V3 extension folders
  bridge.py     # Local native-messaging host installer for Chromium and Firefox
  native_host.py # Native messaging stdio protocol: status/list/get/save (unlocked only)
  browser_extension/
    manifest.json  # Shared Manifest V3 source (pinned public key/extension ID)
    compat.js      # Cross-browser adapter for chrome.* callbacks / Firefox browser.* promises
    generator.js   # Web Crypto password generator and entropy/strength calculation
    background.js  # Native messaging, in-memory pending saves, autofill, clipboard-clear timer
    content.js     # Login/signup detection, save prompt, autofill, generated-password fill
    popup.html     # Popup markup (Vault tab + Generate Strong Password tab)
    popup.js       # Popup logic (generator, copy auto-clear, save, safe URL validation)
    popup.css      # Popup styling
  __main__.py   # Enables `python -m wjd_pass`
tests/
  test_wjd.py        # Crypto, storage, generator, remote detection, and end-to-end CLI tests
  test_wjd_browser.py # Native host protocol, strict origin checks, lock enforcement, installer,
                      # Chrome/Firefox builds, generator rules, extension security/CSP checks
```

## Development

```bash
python -m unittest discover -s tests -v
```

Vault format v1 (`WJD1`) is unchanged, so existing vaults and backups remain readable.

## ملخص بالعربية (Arabic Summary)

`wjd password` أداة محلية لإدارة كلمات المرور بتشفير «صفر معرفة»: تُشفَّر الخزنة محلياً باستخدام Argon2id + HKDF-SHA256 + AES-256-GCM، ولا تُخزَّن كلمة المرور الرئيسية ولا تُرسل البيانات إلى أي شبكة.

- **إضافة متصفح متعددة:** تدعم Chrome وChromium وEdge وBrave وFirefox من مصدر مشترك، مع بناءين منفصلين (`dist/chrome` و`dist/firefox`)؛ يستخدم بناء Firefox خاصية `background.scripts` لتفادي خطأ `background.service_worker`. ثبّت الجسر بالأمر `wjd browser install --browser all` ثم حمّل مجلد البناء المناسب لمتصفحك.
- **مولّد كلمات مرور:** تبويب داخل النافذة المنبثقة بطول 12–64، مع اختيار أنواع الأحرف وتجنّب الأحرف المتشابهة، ومؤشر قوة/إنتروبيا مباشر، ونسخ مع مسح تلقائي للمحفظة بعد 20 ثانية (بأفضل جهد)، وتعبئة تلقائية في حقول التسجيل/كلمة المرور، وحفظ مباشر في الخزنة المشفرة.
- **الأمان:** يجب فتح الخزنة عبر `wjd unlock` قبل القراءة أو الحفظ؛ لا تُخزَّن الأسرار في تخزين المتصفح أو الشبكة أو السجلات، ويُتحقق من هوية الإضافة بدقة، وتُطبَّق سياسة CSP صارمة، مع محاولة مسح المتغيرات الحساسة من الذاكرة حيث أمكن.
- **تنبيه أمني صادق:** من يحصل على ملف الخزنة `vault.enc` يمكنه محاولة تخمين كلمة المرور الرئيسية دون اتصال؛ استخدم كلمة مرور رئيسية طويلة وفريدة أو عبارة مرور، وفعّل تشفير القرص. أثناء جلسة الفتح يُحفظ المفتاح المشتق في `session.json` (صلاحيات 0600)، وأي اختراق لنظام التشغيل أو المتصفح أو إضافة أخرى واسعة الصلاحيات قد يلتقط كلمات المرور. لا توجد استعادة لكلمة المرور الرئيسية المفقودة.

## Author

Abdullah Shaker — [github.com/abdullh-alshref](https://github.com/abdullh-alshref)
