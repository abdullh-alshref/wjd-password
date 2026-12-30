#!/bin/sh
# wjd password — zero-dependency one-command installer for Linux and macOS.
#
# Downloads the prebuilt standalone release archive and checksums.txt from
# GitHub, verifies SHA-256 fail-closed, validates the archive member allowlist
# before extraction, installs the binary and bundled extension/guide assets
# per-user without sudo, updates PATH idempotently, registers the native
# messaging host, and opens the offline guide once on a fresh install.

set -eu
umask 077

REPO="abdullh-alshref/wjd-password"
RELEASE_BASE="https://github.com/$REPO/releases/latest/download"

INSTALL_DIR=${WJD_INSTALL_DIR:-"$HOME/.local/bin"}
SHARE_DIR=${WJD_SHARE_DIR:-"$HOME/.local/share/wjd-password"}
EXT_ROOT=${WJD_EXTENSION_DIR:-"$SHARE_DIR/extension"}
DATA_DIR=${WJD_HOME:-"$HOME/.wjd_pass"}
NO_OPEN=0
TMP_DIR=""
OS_NAME=""
ARCH_NAME=""
TARGET_CANDIDATES=""
TARGET=""
RELEASE_ASSET=""
PKG_DIR=""

usage() {
    cat <<'EOF'
Usage: install.sh [--no-open] [--help]

Installs the latest prebuilt wjd release without Rust, Cargo, compilers,
Python, build tools, or administrator rights:
  binary    -> ~/.local/bin/wjd
  extension -> ~/.local/share/wjd-password/extension/{chrome,firefox}
  guide     -> ~/.local/share/wjd-password/guide.html (+ guide assets)

Only checksums.txt and the matching standalone archive are downloaded. The
archive's SHA-256 is verified before extraction and every archive member is
validated against a strict allowlist. The archive already contains the
extension builds, guide assets, README, and LICENSE; no local compilation is
performed. The offline guide opens once on a fresh install.

On Linux x86_64 the static musl archive is preferred so the binary runs across
glibc and musl distributions; the gnu archive is used only if the musl asset is
not published for the current release.

Options:
  --no-open       Do not open the offline guide after installation.
  -h, --help      Show this help.

Environment overrides:
  WJD_INSTALL_DIR    Override the binary install directory (~/.local/bin).
  WJD_SHARE_DIR      Override the shared assets directory (~/.local/share/wjd-password).
  WJD_EXTENSION_DIR  Override the browser extension install directory.
  WJD_HOME           Override the vault data directory (~/.wjd_pass).
  WJD_NO_GUIDE=1     Do not open the offline guide after installation.
EOF
}

say() {
    printf '%s\n' "$*"
}

step() {
    printf '[%s/%s] %s\n' "$1" "$2" "$3"
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf -- "$TMP_DIR"
    fi
}
trap cleanup 0
trap 'exit 1' HUP INT TERM

for arg in "$@"; do
    case "$arg" in
        --no-open) NO_OPEN=1 ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $arg (try --help)" ;;
    esac
done

detect_target() {
    TARGET_CANDIDATES=""
    OS_NAME=$(uname -s 2>/dev/null || printf 'unknown')
    ARCH_NAME=$(uname -m 2>/dev/null || printf 'unknown')
    case "$OS_NAME" in
        Darwin)
            # Under Rosetta 2, uname reports x86_64 even on Apple Silicon.
            # Prefer the native arm64 build when translation is active.
            if [ "$ARCH_NAME" = "x86_64" ]; then
                translated=$(sysctl -in sysctl.proc_translated 2>/dev/null || printf '0')
                case "$translated" in
                    1|true|TRUE|yes) ARCH_NAME="arm64" ;;
                esac
            fi
            case "$ARCH_NAME" in
                arm64|aarch64)
                    TARGET_CANDIDATES="aarch64-apple-darwin"
                    ;;
                x86_64|amd64)
                    TARGET_CANDIDATES="x86_64-apple-darwin"
                    ;;
                *)
                    return 1
                    ;;
            esac
            ;;
        Linux)
            case "$ARCH_NAME" in
                x86_64|amd64)
                    # Prefer the fully static musl build; fall back to gnu only
                    # if the musl archive is absent for the release.
                    TARGET_CANDIDATES="x86_64-unknown-linux-musl x86_64-unknown-linux-gnu"
                    ;;
                *)
                    return 1
                    ;;
            esac
            ;;
        *)
            return 1
            ;;
    esac
    return 0
}

# Download a URL to a destination path.
# Returns 0 on success, 2 when the server reports 404/410 (asset/release
# missing), and 1 for other network or tool failures.
download_url() {
    url=$1
    dest=$2
    if command -v curl >/dev/null 2>&1; then
        http_code=""
        if http_code=$(curl -sSL --connect-timeout 15 --retry 2 --retry-delay 1 -o "$dest" -w '%{http_code}' "$url" 2>/dev/null); then
            case "$http_code" in
                200) return 0 ;;
                404|410) return 2 ;;
                *) return 1 ;;
            esac
        fi
        return 1
    fi
    if command -v wget >/dev/null 2>&1; then
        status=0
        wget -q --timeout=20 --tries=2 -O "$dest" "$url" 2>/dev/null || status=$?
        if [ "$status" -eq 0 ]; then
            return 0
        fi
        if [ "$status" -eq 8 ]; then
            return 2
        fi
        return 1
    fi
    return 1
}

download_release_asset() {
    asset=$1
    dest=$2
    download_url "$RELEASE_BASE/$asset" "$dest"
}

sha256_tool() {
    if command -v sha256sum >/dev/null 2>&1; then
        printf 'sha256sum'
    elif command -v shasum >/dev/null 2>&1; then
        printf 'shasum'
    elif command -v openssl >/dev/null 2>&1; then
        printf 'openssl'
    else
        printf ''
    fi
}

sha256_file() {
    file=$1
    tool=$(sha256_tool)
    case "$tool" in
        sha256sum) sha256sum "$file" | awk '{print $1}' ;;
        shasum) shasum -a 256 "$file" | awk '{print $1}' ;;
        openssl) openssl dgst -sha256 "$file" | awk '{print $NF}' ;;
        *) die "No SHA-256 tool found (need sha256sum, shasum, or openssl)." ;;
    esac
}

verify_checksum() {
    file=$1
    asset=$2
    checksums=$3
    expected=$(awk -v name="$asset" '
        {
            gsub(/\r$/, "")
            if ($0 ~ /^[[:space:]]*$/) next
            if (NF < 2) next
            hash = $1
            fname = $2
            sub(/^\*/, "", fname)
            if (fname == name) {
                count++
                value = tolower(hash)
            }
        }
        END {
            if (count == 0) {
                print "MISSING"
            } else if (count > 1) {
                print "DUPLICATE"
            } else {
                print value
            }
        }
    ' "$checksums")
    case "$expected" in
        MISSING) die "No checksum entry for $asset in checksums.txt. Aborting." ;;
        DUPLICATE) die "Duplicate checksum entries for $asset in checksums.txt. Aborting." ;;
    esac
    if ! printf '%s' "$expected" | grep -Eq '^[0-9a-f]{64}$'; then
        die "Invalid checksum entry for $asset in checksums.txt. Aborting."
    fi
    actual=$(sha256_file "$file" | tr 'A-F' 'a-f')
    if [ "$actual" != "$expected" ]; then
        die "SHA-256 verification FAILED for $asset (expected $expected, got $actual). Aborting without installing."
    fi
    say "  verified SHA-256: $asset"
}

validate_tar_members() {
    archive=$1
    command -v tar >/dev/null 2>&1 || die "tar is required to extract $archive."
    member_list=$(tar -tzf "$archive" 2>/dev/null) || die "Could not read archive $archive."
    [ -n "$member_list" ] || die "Release archive $archive is empty."
    if ! printf '%s\n' "$member_list" | awk '
        function allowed(name) {
            if (name == "wjd" || name == "README.md" || name == "LICENSE" ||
                name == "guide.html" || name == "guide.css" || name == "guide.js") return 1
            if (name ~ /^icons\/icon(\.svg|(16|32|48|128)\.png)$/) return 1
            if (name ~ /^extension\/(chrome|firefox)\/(manifest\.json|compat\.js|background\.js|content\.js|popup\.html|popup\.css|popup\.js|guide\.html|guide\.css|guide\.js)$/) return 1
            if (name ~ /^extension\/(chrome|firefox)\/icons\/icon(\.svg|(16|32|48|128)\.png)$/) return 1
            return 0
        }
        BEGIN {
            required["wjd"] = 1
            required["README.md"] = 1
            required["LICENSE"] = 1
            required["guide.html"] = 1
            required["guide.css"] = 1
            required["guide.js"] = 1
            required["icons/icon128.png"] = 1
            required["extension/chrome/manifest.json"] = 1
            required["extension/chrome/guide.html"] = 1
            required["extension/chrome/guide.js"] = 1
            required["extension/chrome/icons/icon128.png"] = 1
            required["extension/firefox/manifest.json"] = 1
            required["extension/firefox/guide.html"] = 1
            required["extension/firefox/guide.js"] = 1
            required["extension/firefox/icons/icon128.png"] = 1
            ok = 1
        }
        {
            if (!allowed($0)) {
                print "unexpected archive member: " $0 > "/dev/stderr"
                ok = 0
            } else {
                seen[$0] = 1
            }
        }
        END {
            for (name in required) {
                if (!(name in seen)) {
                    print "archive is missing required member: " name > "/dev/stderr"
                    ok = 0
                }
            }
            exit (ok ? 0 : 1)
        }
    '; then
        die "Refusing to extract unsafe or incomplete archive contents from $archive."
    fi
    verbose_list=$(tar -tvzf "$archive" 2>/dev/null) || die "Could not inspect archive $archive."
    if ! printf '%s\n' "$verbose_list" | awk '
        BEGIN { ok = 1 }
        $1 !~ /^-/ {
            print "non-regular archive member: " $0 > "/dev/stderr"
            ok = 0
        }
        END { exit (ok ? 0 : 1) }
    '; then
        die "Refusing to extract non-regular archive member from $archive."
    fi
}

extract_package() {
    archive=$1
    validate_tar_members "$archive"
    mkdir -p "$TMP_DIR/package"
    tar -xzf "$archive" -C "$TMP_DIR/package" || die "Could not extract $archive."
    PKG_DIR="$TMP_DIR/package"
    for required in \
        wjd README.md LICENSE guide.html guide.css guide.js \
        icons/icon128.png \
        extension/chrome/manifest.json \
        extension/chrome/guide.html \
        extension/chrome/guide.js \
        extension/chrome/icons/icon128.png \
        extension/firefox/manifest.json \
        extension/firefox/guide.html \
        extension/firefox/guide.js \
        extension/firefox/icons/icon128.png; do
        [ -f "$PKG_DIR/$required" ] && [ ! -L "$PKG_DIR/$required" ] ||
            die "Release archive is missing regular required file: $required"
    done
    chmod 0755 "$PKG_DIR/wjd"
}

prepare_release() {
    checksums="$TMP_DIR/checksums.txt"
    rc=0
    download_release_asset "checksums.txt" "$checksums" || rc=$?
    if [ "$rc" -eq 2 ]; then
        die "No published release was found (checksums.txt missing at $RELEASE_BASE)."
    fi
    if [ "$rc" -ne 0 ]; then
        die "Could not download checksums.txt from $RELEASE_BASE (network error)."
    fi

    for candidate in $TARGET_CANDIDATES; do
        asset="wjd-$candidate.tar.gz"
        archive="$TMP_DIR/$asset"
        rc=0
        download_release_asset "$asset" "$archive" || rc=$?
        if [ "$rc" -eq 2 ]; then
            say "  prebuilt archive $asset is not published for this release; trying next target"
            continue
        fi
        if [ "$rc" -ne 0 ]; then
            die "Could not download $asset from $RELEASE_BASE (network error)."
        fi
        say "  downloaded checksums.txt and $asset"
        # Mandatory integrity gate: verify before extraction or installation.
        verify_checksum "$archive" "$asset" "$checksums"
        extract_package "$archive"
        TARGET="$candidate"
        RELEASE_ASSET="$asset"
        return 0
    done
    die "No prebuilt release archive exists for this platform (tried: $TARGET_CANDIDATES)."
}

validate_safe_path() {
    label=$1
    value=$2
    [ -n "$value" ] || die "$label cannot be empty."
    if printf '%s' "$value" | LC_ALL=C grep -q '[[:cntrl:]]'; then
        die "$label contains control characters and cannot be used safely."
    fi
}

install_binary() {
    validate_safe_path "Install directory" "$INSTALL_DIR"
    mkdir -p "$INSTALL_DIR" || die "Could not create install directory: $INSTALL_DIR"
    INSTALL_DIR=$(CDPATH= cd -- "$INSTALL_DIR" && pwd -P) ||
        die "Could not resolve install directory: $INSTALL_DIR"
    validate_safe_path "Install directory" "$INSTALL_DIR"
    tmp_dest=$(mktemp "$INSTALL_DIR/.wjd.tmp.XXXXXX") ||
        die "Could not create a temporary file in $INSTALL_DIR"
    if ! cp "$PKG_DIR/wjd" "$tmp_dest"; then
        rm -f -- "$tmp_dest"
        die "Could not copy wjd binary into $INSTALL_DIR"
    fi
    if ! chmod 0755 "$tmp_dest" || ! mv -f -- "$tmp_dest" "$INSTALL_DIR/wjd"; then
        rm -f -- "$tmp_dest"
        die "Could not install wjd binary to $INSTALL_DIR/wjd"
    fi
    say "  installed binary: $INSTALL_DIR/wjd"
}

copy_public_file() {
    src=$1
    dst=$2
    parent=$(dirname -- "$dst")
    mkdir -p "$parent" || die "Could not create asset directory: $parent"
    if [ -L "$dst" ]; then
        die "Refusing to overwrite symbolic link: $dst"
    fi
    if [ -e "$dst" ] && [ ! -f "$dst" ]; then
        die "Refusing to overwrite non-regular file: $dst"
    fi
    tmp_asset=$(mktemp "$parent/.wjd.asset.XXXXXX") ||
        die "Could not create temporary asset file in $parent"
    if ! cp "$src" "$tmp_asset" || ! chmod 0644 "$tmp_asset" || ! mv -f -- "$tmp_asset" "$dst"; then
        rm -f -- "$tmp_asset"
        die "Could not install asset file: $dst"
    fi
}

replace_public_dir() {
    src=$1
    dst=$2
    parent=$(dirname -- "$dst")
    mkdir -p "$parent" || die "Could not create asset directory: $parent"
    if [ -L "$dst" ]; then
        die "Refusing to replace symbolic link: $dst"
    fi
    if [ -e "$dst" ] && [ ! -d "$dst" ]; then
        die "Refusing to replace non-directory asset path: $dst"
    fi
    staging=$(mktemp -d "$parent/.wjd-asset.XXXXXX") ||
        die "Could not create staging directory in $parent"
    if ! cp -R "$src/." "$staging/" || ! chmod -R u+rwX,go+rX "$staging"; then
        rm -rf -- "$staging"
        die "Could not stage asset directory: $dst"
    fi
    if [ -e "$dst" ] && ! rm -rf -- "$dst"; then
        rm -rf -- "$staging"
        die "Could not replace asset directory: $dst"
    fi
    if ! mv -- "$staging" "$dst"; then
        rm -rf -- "$staging"
        die "Could not install asset directory: $dst"
    fi
}

install_assets() {
    validate_safe_path "Share directory" "$SHARE_DIR"
    validate_safe_path "Extension directory" "$EXT_ROOT"
    if [ -L "$SHARE_DIR" ]; then
        die "Share directory must not be a symbolic link: $SHARE_DIR"
    fi
    if [ -e "$SHARE_DIR" ] && [ ! -d "$SHARE_DIR" ]; then
        die "Share path is not a directory: $SHARE_DIR"
    fi
    mkdir -p "$SHARE_DIR" || die "Could not create share directory: $SHARE_DIR"
    SHARE_DIR=$(CDPATH= cd -- "$SHARE_DIR" && pwd -P) ||
        die "Could not resolve share directory: $SHARE_DIR"
    validate_safe_path "Share directory" "$SHARE_DIR"

    if [ -L "$EXT_ROOT" ]; then
        die "Extension directory must not be a symbolic link: $EXT_ROOT"
    fi
    if [ -e "$EXT_ROOT" ] && [ ! -d "$EXT_ROOT" ]; then
        die "Extension path is not a directory: $EXT_ROOT"
    fi
    mkdir -p "$EXT_ROOT" || die "Could not create extension directory: $EXT_ROOT"
    EXT_ROOT=$(CDPATH= cd -- "$EXT_ROOT" && pwd -P) ||
        die "Could not resolve extension directory: $EXT_ROOT"
    validate_safe_path "Extension directory" "$EXT_ROOT"

    for asset in README.md LICENSE guide.html guide.css guide.js; do
        copy_public_file "$PKG_DIR/$asset" "$SHARE_DIR/$asset"
    done
    replace_public_dir "$PKG_DIR/icons" "$SHARE_DIR/icons"
    replace_public_dir "$PKG_DIR/extension/chrome" "$EXT_ROOT/chrome"
    replace_public_dir "$PKG_DIR/extension/firefox" "$EXT_ROOT/firefox"

    say "  installed extension: $EXT_ROOT/chrome"
    say "  installed extension: $EXT_ROOT/firefox"
    say "  installed guide:     $SHARE_DIR/guide.html"
}

shell_single_quote() {
    _wjd_remaining=$1
    _wjd_quoted=""
    while :; do
        case "$_wjd_remaining" in
            *"'"*)
                _wjd_prefix=${_wjd_remaining%%\'*}
                _wjd_remaining=${_wjd_remaining#*\'}
                _wjd_quoted="$_wjd_quoted$_wjd_prefix'\\''"
                ;;
            *)
                _wjd_quoted="$_wjd_quoted$_wjd_remaining"
                break
                ;;
        esac
    done
    printf "'%s'" "$_wjd_quoted"
}

fish_single_quote() {
    _fish_remaining=$1
    _fish_quoted=""
    while :; do
        case "$_fish_remaining" in
            *\\*)
                _fish_prefix=${_fish_remaining%%\\*}
                _fish_remaining=${_fish_remaining#*\\}
                _fish_quoted="$_fish_quoted$_fish_prefix\\\\"
                ;;
            *"'"*)
                _fish_prefix=${_fish_remaining%%\'*}
                _fish_remaining=${_fish_remaining#*\'}
                _fish_quoted="$_fish_quoted$_fish_prefix\\'"
                ;;
            *)
                _fish_quoted="$_fish_quoted$_fish_remaining"
                break
                ;;
        esac
    done
    printf "'%s'" "$_fish_quoted"
}

update_path() {
    shell_name=$(basename "${SHELL:-sh}")
    case "$shell_name" in
        zsh)
            rc_file="$HOME/.zshrc"
            ;;
        fish)
            rc_file="${XDG_CONFIG_HOME:-$HOME/.config}/fish/config.fish"
            ;;
        bash)
            rc_file="$HOME/.bashrc"
            ;;
        *)
            rc_file="$HOME/.profile"
            ;;
    esac

    mkdir -p "$(dirname "$rc_file")" || die "Could not create directory for $rc_file"
    if [ -f "$rc_file" ] && grep -F "# >>> wjd password >>>" "$rc_file" >/dev/null 2>&1; then
        say "  PATH entry already present in $rc_file"
    else
        trimmed_dir=$(printf '%s' "$INSTALL_DIR" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
        if [ "$shell_name" = "fish" ]; then
            fish_dir=$(fish_single_quote "$trimmed_dir")
            {
                printf '\n# >>> wjd password >>>\n'
                printf 'if not contains -- %s $PATH\n' "$fish_dir"
                printf '    set -gx PATH %s $PATH\n' "$fish_dir"
                printf 'end\n'
                printf '# <<< wjd password <<<\n'
            } >>"$rc_file" || die "Could not update $rc_file"
        else
            quoted_dir=$(shell_single_quote "$trimmed_dir")
            {
                printf '\n# >>> wjd password >>>\n'
                printf '_wjd_bin_dir=%s\n' "$quoted_dir"
                printf 'case ":$PATH:" in\n'
                printf '  *":$_wjd_bin_dir:"*) ;;\n'
                printf '  *) export PATH="$_wjd_bin_dir:$PATH" ;;\n'
                printf 'esac\n'
                printf 'unset _wjd_bin_dir\n'
                printf '# <<< wjd password <<<\n'
            } >>"$rc_file" || die "Could not update $rc_file"
        fi
        say "  added $INSTALL_DIR to PATH in $rc_file"
    fi

    case ":${PATH:-}:" in
        *:"$INSTALL_DIR":*)
            say "  $INSTALL_DIR is already on PATH; 'wjd' is ready now."
            ;;
        *)
            if [ "$shell_name" = "fish" ]; then
                say "  To use 'wjd' in this terminal now, run:"
                say "    set -gx PATH $(fish_single_quote "$INSTALL_DIR") \$PATH"
            else
                say "  To use 'wjd' in this terminal now, run:"
                printf '    export PATH=%s:$PATH\n' "$(shell_single_quote "$INSTALL_DIR")"
            fi
            ;;
    esac
}

register_browser_host() {
    if NO_COLOR=1 "$INSTALL_DIR/wjd" browser install >/dev/null 2>"$TMP_DIR/browser-install.err"; then
        say "  registered native messaging host for Chrome, Chromium, Edge, Brave, and Firefox."
    else
        say "Warning: automatic native host registration failed."
        if [ -s "$TMP_DIR/browser-install.err" ]; then
            sed 's/^/  /' "$TMP_DIR/browser-install.err" >&2 || true
        fi
        say "Run '$INSTALL_DIR/wjd browser install' to finish browser setup."
    fi
}

check_clipboard_helpers() {
    os_name=$(uname -s 2>/dev/null || printf 'unknown')
    case "$os_name" in
        Darwin)
            if command -v pbcopy >/dev/null 2>&1 && command -v pbpaste >/dev/null 2>&1; then
                say "  clipboard: macOS pbcopy/pbpaste available."
            else
                say "  clipboard: pbcopy/pbpaste not found; use 'wjd get <name> --show' if copying fails."
            fi
            ;;
        Linux)
            if [ -n "${WAYLAND_DISPLAY:-}" ]; then
                if command -v wl-copy >/dev/null 2>&1 && command -v wl-paste >/dev/null 2>&1; then
                    say "  clipboard: Wayland session detected; wl-copy/wl-paste available."
                else
                    say "  clipboard: Wayland session detected but wl-clipboard is missing."
                    say "    Install wl-clipboard (wl-copy/wl-paste) if clipboard copy fails; 'wjd get --show' always works."
                fi
            elif [ -n "${DISPLAY:-}" ]; then
                if command -v xclip >/dev/null 2>&1 || command -v xsel >/dev/null 2>&1; then
                    say "  clipboard: X11 display detected; xclip/xsel available."
                else
                    say "  clipboard: X11 display detected; install xclip or xsel if clipboard copy fails ('wjd get --show' always works)."
                fi
            else
                say "  clipboard: no graphical session detected (headless/SSH); 'wjd doctor' will warn and 'wjd get --show' works."
            fi
            ;;
        *)
            say "  clipboard: platform '$os_name' not checked; run 'wjd doctor' to verify clipboard support."
            ;;
    esac
}

maybe_open_guide() {
    guide_file="$SHARE_DIR/guide.html"
    [ -f "$guide_file" ] && [ ! -L "$guide_file" ] || return 0
    case "$guide_file" in
        /*) ;;
        *) return 0 ;;
    esac
    if printf '%s' "$guide_file" | LC_ALL=C grep -q '[[:cntrl:]]'; then
        say "Offline guide: $guide_file"
        return 0
    fi

    if [ "$NO_OPEN" -eq 1 ] || [ -n "${WJD_NO_GUIDE:-}" ]; then
        say "Offline guide: $guide_file (auto-open skipped)"
        return 0
    fi

    marker="$DATA_DIR/.guide_shown"
    if [ -e "$marker" ] || [ -L "$marker" ]; then
        return 0
    fi
    if [ -L "$DATA_DIR" ]; then
        say "Offline guide: $guide_file"
        return 0
    fi
    mkdir -p "$DATA_DIR" 2>/dev/null || {
        say "Offline guide: $guide_file"
        return 0
    }
    chmod 700 "$DATA_DIR" 2>/dev/null || true
    if ! ( : >"$marker" ) 2>/dev/null; then
        say "Offline guide: $guide_file"
        return 0
    fi
    chmod 600 "$marker" 2>/dev/null || true

    can_open=1
    if [ "$(id -u 2>/dev/null || printf '1')" = "0" ]; then
        can_open=0
    fi
    if [ -n "${SSH_CONNECTION:-}${SSH_CLIENT:-}${SSH_TTY:-}" ]; then
        can_open=0
    fi
    case "$OS_NAME" in
        Darwin)
            if ! command -v open >/dev/null 2>&1; then
                can_open=0
            fi
            ;;
        Linux)
            if [ -z "${DISPLAY:-}" ] && [ -z "${WAYLAND_DISPLAY:-}" ]; then
                can_open=0
            fi
            if ! command -v xdg-open >/dev/null 2>&1; then
                can_open=0
            fi
            ;;
        *)
            can_open=0
            ;;
    esac

    if [ "$can_open" -eq 1 ]; then
        case "$OS_NAME" in
            Darwin) open "$guide_file" </dev/null >/dev/null 2>&1 & ;;
            Linux) xdg-open "$guide_file" </dev/null >/dev/null 2>&1 & ;;
        esac
        say "  opened offline guide: $guide_file"
    else
        say "  offline guide: $guide_file"
        say "    Open this local file in any browser for setup and security tips."
    fi
}

main() {
    TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/wjd-install.XXXXXX") ||
        die "Could not create a temporary directory."

    step 1 5 "Detecting platform"
    if detect_target; then
        say "  ${OS_NAME}/${ARCH_NAME} -> preferred target ${TARGET_CANDIDATES%% *}"
    else
        die "Unsupported platform ${OS_NAME:-unknown}/${ARCH_NAME:-unknown}. Prebuilt releases support Linux x86_64 and macOS x86_64/arm64; build manually with Cargo from source if needed."
    fi

    step 2 5 "Downloading, verifying, and extracting prebuilt release"
    prepare_release

    step 3 5 "Installing wjd and bundled extension/guide assets"
    install_binary
    install_assets

    step 4 5 "Configuring PATH and browser bridge"
    update_path
    register_browser_host

    step 5 5 "Finishing setup"
    version=""
    version=$(NO_COLOR=1 "$INSTALL_DIR/wjd" --version 2>/dev/null) || version=""
    if [ -n "$version" ]; then
        say "  version: $version"
    fi
    check_clipboard_helpers
    maybe_open_guide

    say ""
    say "wjd ready: $INSTALL_DIR/wjd"
    say "Next steps:"
    say "  1. Create your vault:        wjd init"
    say "  2. Add your first account:   wjd add github --gen"
    say "  3. Retrieve securely:        wjd get github"
    say "  4. Lock when finished:       wjd lock"
    say "  5. Load the browser extension from:"
    say "       Chromium/Edge/Brave:     $EXT_ROOT/chrome"
    say "       Firefox:                 $EXT_ROOT/firefox/manifest.json"
    say "  6. Unlock for browser use:   wjd unlock --ttl 5"
    say '  7. Optional Bash prompt:     add eval "$(wjd shell-init bash)" to ~/.bashrc'
    say "  Offline guide:               $SHARE_DIR/guide.html"
}

main "$@"
