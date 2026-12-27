#!/bin/sh
# wjd password — one-command installer for Linux and macOS.
#
# Downloads a prebuilt release binary and browser extension packages from
# GitHub, verifies their SHA-256 checksums, installs everything per-user
# (never uses sudo), updates PATH idempotently, and registers the browser
# native messaging host.
#
# Prebuilt releases require no Rust/Cargo/Python/build tools. Inside a source
# checkout, `--from-source` (or a missing release binary) builds with Cargo.

set -eu

REPO="abdullh-alshref/wjd-password"
RELEASE_BASE="https://github.com/$REPO/releases/latest/download"

INSTALL_DIR=${WJD_INSTALL_DIR:-"$HOME/.local/bin"}
EXT_ROOT=${WJD_EXTENSION_DIR:-"$HOME/.local/share/wjd-password/extension"}
FROM_SOURCE=0
TMP_DIR=""
EXT_READY=0
TARGET=""
RELEASE_ASSET=""
STAGED_RELEASE_BINARY=""
BUILT_BINARY=""

usage() {
    cat <<'EOF'
Usage: install.sh [--from-source] [--help]

Installs the latest wjd release without Rust, Cargo, Python, build tools, or
administrator rights:
  binary    -> ~/.local/bin/wjd
  extension -> ~/.local/share/wjd-password/extension/{chrome,firefox}

Every downloaded asset is verified against the release's SHA-256 checksums.txt
before anything is extracted or installed.

Options:
  --from-source   Build from the local source checkout with Cargo instead of
                  downloading a release (respects CARGO_TARGET_DIR).
  -h, --help      Show this help.

Environment overrides:
  WJD_INSTALL_DIR    Override the binary install directory.
  WJD_EXTENSION_DIR  Override the browser extension install directory.
  CARGO_TARGET_DIR   Used when building from source.
EOF
}

say() {
    printf '%s\n' "$*"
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
    os_name=$(uname -s 2>/dev/null || printf 'unknown')
    arch_name=$(uname -m 2>/dev/null || printf 'unknown')
    case "$os_name:$arch_name" in
        Linux:x86_64|Linux:amd64)
            TARGET="x86_64-unknown-linux-gnu"
            ;;
        Darwin:x86_64)
            TARGET="x86_64-apple-darwin"
            ;;
        Darwin:arm64|Darwin:aarch64)
            TARGET="aarch64-apple-darwin"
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
    say "Verified SHA-256: $asset"
}

extract_binary() {
    archive=$1
    mkdir -p "$TMP_DIR/bin"
    command -v tar >/dev/null 2>&1 || die "tar is required to extract $archive."
    tar -xzf "$archive" -C "$TMP_DIR/bin" || die "Could not extract $archive."
    [ -f "$TMP_DIR/bin/wjd" ] || die "Release archive $archive did not contain wjd."
    chmod 0755 "$TMP_DIR/bin/wjd"
}

# Returns nonzero when no ZIP extractor is available.
extract_zip() {
    zipfile=$1
    dest=$2
    mkdir -p "$dest"
    if command -v unzip >/dev/null 2>&1; then
        unzip -q -o "$zipfile" -d "$dest"
        return $?
    fi
    if command -v bsdtar >/dev/null 2>&1; then
        bsdtar -xf "$zipfile" -C "$dest"
        return $?
    fi
    if command -v jar >/dev/null 2>&1; then
        (cd "$dest" && jar xf "$zipfile")
        return $?
    fi
    if command -v tar >/dev/null 2>&1; then
        if tar -xf "$zipfile" -C "$dest" 2>/dev/null; then
            return 0
        fi
    fi
    return 1
}

prepare_release() {
    RELEASE_ASSET="wjd-$TARGET.tar.gz"
    checksums="$TMP_DIR/checksums.txt"
    binary_archive="$TMP_DIR/$RELEASE_ASSET"
    chrome_zip="$TMP_DIR/wjd-extension-chromium.zip"
    firefox_zip="$TMP_DIR/wjd-extension-firefox.zip"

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

    rc=0
    download_release_asset "wjd-extension-chromium.zip" "$chrome_zip" || rc=$?
    if [ "$rc" -eq 2 ]; then
        die "Release asset wjd-extension-chromium.zip is missing from the latest release."
    fi
    if [ "$rc" -ne 0 ]; then
        die "Could not download wjd-extension-chromium.zip from $RELEASE_BASE (network error)."
    fi

    rc=0
    download_release_asset "wjd-extension-firefox.zip" "$firefox_zip" || rc=$?
    if [ "$rc" -eq 2 ]; then
        die "Release asset wjd-extension-firefox.zip is missing from the latest release."
    fi
    if [ "$rc" -ne 0 ]; then
        die "Could not download wjd-extension-firefox.zip from $RELEASE_BASE (network error)."
    fi

    # Mandatory integrity gate: verify every downloaded asset before any
    # extraction or installation happens.
    verify_checksum "$binary_archive" "$RELEASE_ASSET" "$checksums"
    verify_checksum "$chrome_zip" "wjd-extension-chromium.zip" "$checksums"
    verify_checksum "$firefox_zip" "wjd-extension-firefox.zip" "$checksums"

    extract_binary "$binary_archive"
    STAGED_RELEASE_BINARY="$TMP_DIR/bin/wjd"

    if extract_zip "$chrome_zip" "$TMP_DIR/ext/chrome" &&
        extract_zip "$firefox_zip" "$TMP_DIR/ext/firefox"; then
        [ -f "$TMP_DIR/ext/chrome/manifest.json" ] ||
            die "Downloaded Chromium extension package is missing manifest.json."
        [ -f "$TMP_DIR/ext/firefox/manifest.json" ] ||
            die "Downloaded Firefox extension package is missing manifest.json."
        EXT_READY=1
    else
        say "No ZIP extractor found; the verified wjd binary will generate the extension builds."
    fi
    return 0
}

install_binary() {
    source_binary=$1
    mkdir -p "$INSTALL_DIR" || die "Could not create install directory: $INSTALL_DIR"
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
    say "Installed binary:   $INSTALL_DIR/wjd"
}

install_extension() {
    mkdir -p "$EXT_ROOT" || die "Could not create extension directory: $EXT_ROOT"
    rm -rf -- "$EXT_ROOT/chrome" "$EXT_ROOT/firefox"
    if [ "$EXT_READY" -eq 1 ]; then
        mv "$TMP_DIR/ext/chrome" "$EXT_ROOT/chrome" ||
            die "Could not install Chromium extension into $EXT_ROOT/chrome"
        mv "$TMP_DIR/ext/firefox" "$EXT_ROOT/firefox" ||
            die "Could not install Firefox extension into $EXT_ROOT/firefox"
        say "Installed extension: $EXT_ROOT/chrome"
        say "Installed extension: $EXT_ROOT/firefox"
    else
        if ! NO_COLOR=1 "$INSTALL_DIR/wjd" browser build --output "$EXT_ROOT" >/dev/null; then
            die "Could not build browser extensions into $EXT_ROOT"
        fi
        say "Built extension:    $EXT_ROOT/chrome"
        say "Built extension:    $EXT_ROOT/firefox"
    fi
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

    mkdir -p "$(dirname "$rc_file")"
    if [ -f "$rc_file" ] && grep -F "# >>> wjd password >>>" "$rc_file" >/dev/null 2>&1; then
        say "PATH entry already present in $rc_file"
        return
    fi

    if [ "$shell_name" = "fish" ]; then
        {
            printf '\n# >>> wjd password >>>\n'
            printf 'if not contains -- "%s" $PATH\n' "$INSTALL_DIR"
            printf '    set -gx PATH "%s" $PATH\n' "$INSTALL_DIR"
            printf 'end\n'
            printf '# <<< wjd password <<<\n'
        } >>"$rc_file"
    else
        {
            printf '\n# >>> wjd password >>>\n'
            printf 'case ":$PATH:" in\n'
            printf '  *":%s:"*) ;;\n' "$INSTALL_DIR"
            printf '  *) export PATH="%s:$PATH" ;;\n' "$INSTALL_DIR"
            printf 'esac\n'
            printf '# <<< wjd password <<<\n'
        } >>"$rc_file"
    fi
    say "Added $INSTALL_DIR to PATH in $rc_file (open a new shell or reload it)."
}

register_browser_host() {
    if NO_COLOR=1 "$INSTALL_DIR/wjd" browser install >/dev/null 2>"$TMP_DIR/browser-install.err"; then
        say "Registered native messaging host for Chrome, Chromium, Edge, Brave, and Firefox."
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
                say "Clipboard: macOS pbcopy/pbpaste available."
            else
                say "Clipboard: pbcopy/pbpaste not found; use 'wjd get <name> --show' if copying fails."
            fi
            ;;
        Linux)
            if [ -n "${WAYLAND_DISPLAY:-}" ]; then
                if command -v wl-copy >/dev/null 2>&1 && command -v wl-paste >/dev/null 2>&1; then
                    say "Clipboard: Wayland session detected; wl-copy/wl-paste available."
                else
                    say "Clipboard: Wayland session detected but wl-clipboard is missing."
                    say "  Install wl-clipboard (wl-copy/wl-paste) if clipboard copy fails; 'wjd get --show' always works."
                fi
            elif [ -n "${DISPLAY:-}" ]; then
                if command -v xclip >/dev/null 2>&1 || command -v xsel >/dev/null 2>&1; then
                    say "Clipboard: X11 display detected; xclip/xsel available."
                else
                    say "Clipboard: X11 display detected; install xclip or xsel if clipboard copy fails ('wjd get --show' always works)."
                fi
            else
                say "Clipboard: no graphical session detected (headless/SSH); 'wjd doctor' will warn and 'wjd get --show' works."
            fi
            ;;
        *)
            say "Clipboard: platform '$os_name' not checked; run 'wjd doctor' to verify clipboard support."
            ;;
    esac
}

main() {
    TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/wjd-install.XXXXXX") ||
        die "Could not create a temporary directory."

    if [ "$FROM_SOURCE" -eq 1 ]; then
        build_from_source
        resolved_binary="$BUILT_BINARY"
    else
        if detect_target; then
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
            platform_desc="$(uname -s 2>/dev/null || printf 'unknown')/$(uname -m 2>/dev/null || printf 'unknown')"
            try_source_fallback "No prebuilt release binary exists for $platform_desc"
            resolved_binary="$BUILT_BINARY"
        fi
    fi

    install_binary "$resolved_binary"
    install_extension
    update_path
    register_browser_host

    version=""
    version=$(NO_COLOR=1 "$INSTALL_DIR/wjd" --version 2>/dev/null) || version=""
    if [ -n "$version" ]; then
        say "Version:            $version"
    fi

    check_clipboard_helpers

    say ""
    say "Next steps:"
    say "  1. Open a new terminal (or reload your shell startup file)."
    say "  2. Create your vault:        wjd init"
    say "  3. Add your first account:   wjd add github --gen"
    say "  4. Load the browser extension from:"
    say "       Chromium/Edge/Brave:     $EXT_ROOT/chrome"
    say "       Firefox:                 $EXT_ROOT/firefox/manifest.json"
    say "  5. Unlock for the browser bridge when needed: wjd unlock --ttl 5"
}

main "$@"
