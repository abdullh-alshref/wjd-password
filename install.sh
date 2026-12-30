#!/bin/sh
# wjd password — one-command installer for Linux and macOS.
#
# Downloads only checksums.txt and the prebuilt release binary archive from
# GitHub, verifies SHA-256 before extraction, installs per-user (never uses
# sudo), builds both browser extensions locally from the verified binary,
# updates PATH idempotently, registers the native messaging host, and opens
# the offline onboarding guide once on a fresh install.

set -eu
umask 077

REPO="abdullh-alshref/wjd-password"
RELEASE_BASE="https://github.com/$REPO/releases/latest/download"

INSTALL_DIR=${WJD_INSTALL_DIR:-"$HOME/.local/bin"}
EXT_ROOT=${WJD_EXTENSION_DIR:-"$HOME/.local/share/wjd-password/extension"}
DATA_DIR=${WJD_HOME:-"$HOME/.wjd_pass"}
FROM_SOURCE=0
NO_OPEN=0
TMP_DIR=""
TARGET=""
OS_NAME=""
ARCH_NAME=""
RELEASE_ASSET=""
STAGED_RELEASE_BINARY=""
BUILT_BINARY=""

usage() {
    cat <<'EOF'
Usage: install.sh [--from-source] [--no-open] [--help]

Installs the latest wjd release without Rust, Cargo, Python, build tools, or
administrator rights:
  binary    -> ~/.local/bin/wjd
  extension -> ~/.local/share/wjd-password/extension/{chrome,firefox}

Only checksums.txt and the prebuilt binary archive are downloaded. Every
downloaded asset is verified against the release's SHA-256 checksums.txt
before extraction, and the verified binary builds both extensions locally.
The offline quick-start guide opens once on a fresh install.

Options:
  --from-source   Build from the local source checkout with Cargo instead of
                  downloading a release (respects CARGO_TARGET_DIR).
  --no-open       Do not open the offline guide after installation.
  -h, --help      Show this help.

Environment overrides:
  WJD_INSTALL_DIR    Override the binary install directory.
  WJD_EXTENSION_DIR  Override the browser extension install directory.
  WJD_HOME           Override the vault data directory (~/.wjd_pass).
  CARGO_TARGET_DIR   Used when building from source.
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
        --from-source) FROM_SOURCE=1 ;;
        --no-open) NO_OPEN=1 ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $arg (try --help)" ;;
    esac
done

SCRIPT_DIR=""
if [ -n "${0:-}" ] && [ -f "$0" ]; then
    SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || SCRIPT_DIR=""
fi

find_repo_root() {
    candidate_pwd=$(pwd)
    for candidate in "$candidate_pwd" "$SCRIPT_DIR"; do
        if [ -n "$candidate" ] && [ -f "$candidate/Cargo.toml" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

ensure_cargo() {
    if ! command -v cargo >/dev/null 2>&1; then
        if [ -f "${CARGO_HOME:-$HOME/.cargo}/env" ]; then
            # shellcheck disable=SC1091
            . "${CARGO_HOME:-$HOME/.cargo}/env"
        fi
    fi
    command -v cargo >/dev/null 2>&1 || die "Rust/Cargo was not found. Re-run without --from-source to download a prebuilt release, or install Rust from https://rustup.rs."
}

build_from_source() {
    repo_dir=$(find_repo_root) || die "Cannot build from source: Cargo.toml was not found. Run this script from the wjd-password repository."
    ensure_cargo
    say "Building wjd password from source (optimized release)..."
    manifest="$repo_dir/Cargo.toml"
    if [ -f "$repo_dir/Cargo.lock" ]; then
        cargo build --release --locked --manifest-path "$manifest" || die "cargo build failed."
    else
        cargo build --release --manifest-path "$manifest" || die "cargo build failed."
    fi
    target_dir=${CARGO_TARGET_DIR:-"$repo_dir/target"}
    case "$target_dir" in
        /*) ;;
        *) target_dir="$(pwd)/$target_dir" ;;
    esac
    BUILT_BINARY="$target_dir/release/wjd"
    [ -f "$BUILT_BINARY" ] || die "Release binary not found at $BUILT_BINARY"
}

try_source_fallback() {
    reason=$1
    if find_repo_root >/dev/null 2>&1; then
        say "$reason; falling back to building from source."
        build_from_source
    else
        die "$reason and no source checkout was found. Install Rust from https://rustup.rs, clone https://github.com/$REPO.git, and run ./install.sh --from-source."
    fi
}

detect_target() {
    TARGET=""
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
                    TARGET="aarch64-apple-darwin"
                    ;;
                x86_64|amd64)
                    TARGET="x86_64-apple-darwin"
                    ;;
                *)
                    return 1
                    ;;
            esac
            ;;
        Linux)
            case "$ARCH_NAME" in
                x86_64|amd64)
                    TARGET="x86_64-unknown-linux-gnu"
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
            hash = $1
            fname = $2
            sub(/^\*/, "", fname)
            if (fname == name) {
                print tolower(hash)
                exit
            }
        }
    ' "$checksums")
    [ -n "$expected" ] || die "No checksum entry for $asset in checksums.txt. Aborting."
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
        BEGIN { ok = 1; saw_wjd = 0 }
        {
            if ($0 == "wjd" || $0 == "./wjd") {
                saw_wjd = 1
                next
            }
            print "unexpected archive member: " $0 > "/dev/stderr"
            ok = 0
        }
        END {
            if (!saw_wjd) {
                print "archive does not contain wjd" > "/dev/stderr"
                ok = 0
            }
            exit (ok ? 0 : 1)
        }
    '; then
        die "Refusing to extract unexpected or unsafe archive contents from $archive."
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

extract_binary() {
    archive=$1
    validate_tar_members "$archive"
    mkdir -p "$TMP_DIR/bin"
    tar -xzf "$archive" -C "$TMP_DIR/bin" || die "Could not extract $archive."
    [ -f "$TMP_DIR/bin/wjd" ] && [ ! -L "$TMP_DIR/bin/wjd" ] ||
        die "Release archive $archive did not contain a regular wjd binary."
    chmod 0755 "$TMP_DIR/bin/wjd"
}

prepare_release() {
    RELEASE_ASSET="wjd-$TARGET.tar.gz"
    checksums="$TMP_DIR/checksums.txt"
    binary_archive="$TMP_DIR/$RELEASE_ASSET"

    rc=0
    download_release_asset "checksums.txt" "$checksums" || rc=$?
    if [ "$rc" -eq 2 ]; then
        return 2
    fi
    if [ "$rc" -ne 0 ]; then
        die "Could not download checksums.txt from $RELEASE_BASE (network error)."
    fi

    rc=0
    download_release_asset "$RELEASE_ASSET" "$binary_archive" || rc=$?
    if [ "$rc" -eq 2 ]; then
        return 2
    fi
    if [ "$rc" -ne 0 ]; then
        die "Could not download $RELEASE_ASSET from $RELEASE_BASE (network error)."
    fi
    say "  downloaded checksums.txt and $RELEASE_ASSET"

    # Mandatory integrity gate: verify before any extraction or installation.
    verify_checksum "$binary_archive" "$RELEASE_ASSET" "$checksums"
    extract_binary "$binary_archive"
    STAGED_RELEASE_BINARY="$TMP_DIR/bin/wjd"
    return 0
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
    source_binary=$1
    validate_safe_path "Install directory" "$INSTALL_DIR"
    mkdir -p "$INSTALL_DIR" || die "Could not create install directory: $INSTALL_DIR"
    INSTALL_DIR=$(CDPATH= cd -- "$INSTALL_DIR" && pwd -P) ||
        die "Could not resolve install directory: $INSTALL_DIR"
    validate_safe_path "Install directory" "$INSTALL_DIR"
    tmp_dest=$(mktemp "$INSTALL_DIR/.wjd.tmp.XXXXXX") ||
        die "Could not create a temporary file in $INSTALL_DIR"
    if ! cp "$source_binary" "$tmp_dest"; then
        rm -f -- "$tmp_dest"
        die "Could not copy wjd binary into $INSTALL_DIR"
    fi
    if ! chmod 0755 "$tmp_dest" || ! mv -f -- "$tmp_dest" "$INSTALL_DIR/wjd"; then
        rm -f -- "$tmp_dest"
        die "Could not install wjd binary to $INSTALL_DIR/wjd"
    fi
    say "  installed binary: $INSTALL_DIR/wjd"
}

install_extension() {
    validate_safe_path "Extension directory" "$EXT_ROOT"
    if [ -L "$EXT_ROOT" ]; then
        die "Extension directory must not be a symbolic link: $EXT_ROOT"
    fi
    mkdir -p "$EXT_ROOT" || die "Could not create extension directory: $EXT_ROOT"
    EXT_ROOT=$(CDPATH= cd -- "$EXT_ROOT" && pwd -P) ||
        die "Could not resolve extension directory: $EXT_ROOT"
    validate_safe_path "Extension directory" "$EXT_ROOT"
    if ! NO_COLOR=1 "$INSTALL_DIR/wjd" browser build --output "$EXT_ROOT" >/dev/null; then
        die "Could not build browser extensions into $EXT_ROOT"
    fi
    [ -f "$EXT_ROOT/chrome/manifest.json" ] && [ -f "$EXT_ROOT/chrome/guide.html" ] ||
        die "Chrome extension build is incomplete in $EXT_ROOT/chrome"
    [ -f "$EXT_ROOT/firefox/manifest.json" ] && [ -f "$EXT_ROOT/firefox/guide.html" ] ||
        die "Firefox extension build is incomplete in $EXT_ROOT/firefox"
    say "  built extension: $EXT_ROOT/chrome"
    say "  built extension: $EXT_ROOT/firefox"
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
    guide_root=$(CDPATH= cd -- "$EXT_ROOT/chrome" 2>/dev/null && pwd -P) || return 0
    guide_file="$guide_root/guide.html"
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

    step 1 6 "Detecting platform"
    if detect_target; then
        if [ "$FROM_SOURCE" -eq 1 ]; then
            say "  ${OS_NAME}/${ARCH_NAME} (building from local source)"
        else
            say "  ${OS_NAME}/${ARCH_NAME} -> ${TARGET}"
        fi
    else
        say "  ${OS_NAME:-unknown}/${ARCH_NAME:-unknown} (no prebuilt release)"
    fi

    if [ "$FROM_SOURCE" -eq 1 ]; then
        step 2 6 "Building from source"
        build_from_source
        resolved_binary="$BUILT_BINARY"
    elif [ -n "$TARGET" ]; then
        step 2 6 "Downloading and verifying release"
        rc=0
        prepare_release || rc=$?
        if [ "$rc" -eq 2 ]; then
            try_source_fallback "No prebuilt release binary exists for $TARGET"
            resolved_binary="$BUILT_BINARY"
        elif [ "$rc" -ne 0 ]; then
            die "Could not prepare the release download."
        else
            resolved_binary="$STAGED_RELEASE_BINARY"
        fi
    else
        step 2 6 "Building from source"
        try_source_fallback "No prebuilt release binary exists for ${OS_NAME:-unknown}/${ARCH_NAME:-unknown}"
        resolved_binary="$BUILT_BINARY"
    fi

    step 3 6 "Installing wjd binary"
    install_binary "$resolved_binary"

    step 4 6 "Building browser extensions locally"
    install_extension

    step 5 6 "Configuring PATH and browser bridge"
    update_path
    register_browser_host

    step 6 6 "Finishing setup"
    version=""
    version=$(NO_COLOR=1 "$INSTALL_DIR/wjd" --version 2>/dev/null) || version=""
    if [ -n "$version" ]; then
        say "  version: $version"
    fi
    check_clipboard_helpers
    maybe_open_guide

    say ""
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
    say "  Offline guide:               $EXT_ROOT/chrome/guide.html"
}

main "$@"
