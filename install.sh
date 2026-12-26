#!/bin/sh
# Build and install the `wjd` Rust binary into ~/.local/bin without sudo.
# POSIX sh compatible; works on Linux and macOS.

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
INSTALL_DIR=${WJD_INSTALL_DIR:-"$HOME/.local/bin"}

say() {
    printf '%s\n' "$*"
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

# Locate cargo without requiring the user to pre-source rustup's env file.
if ! command -v cargo >/dev/null 2>&1; then
    if [ -f "${CARGO_HOME:-$HOME/.cargo}/env" ]; then
        # shellcheck disable=SC1091
        . "${CARGO_HOME:-$HOME/.cargo}/env"
    fi
fi
command -v cargo >/dev/null 2>&1 || die "Rust/Cargo was not found. Install Rust from https://rustup.rs and re-run this script."

say "Building wjd password (release)..."
(
    cd "$SCRIPT_DIR"
    if [ -f Cargo.lock ]; then
        cargo build --release --locked
    else
        cargo build --release
    fi
) || die "cargo build failed."

BINARY="$SCRIPT_DIR/target/release/wjd"
[ -f "$BINARY" ] || die "Release binary not found at $BINARY"
[ -x "$BINARY" ] || chmod +x "$BINARY"

mkdir -p "$INSTALL_DIR"
if command -v install >/dev/null 2>&1; then
    install -m 0755 "$BINARY" "$INSTALL_DIR/wjd"
else
    cp "$BINARY" "$INSTALL_DIR/wjd.tmp.$$"
    chmod 0755 "$INSTALL_DIR/wjd.tmp.$$"
    mv -f "$INSTALL_DIR/wjd.tmp.$$" "$INSTALL_DIR/wjd"
fi

say "Installed: $INSTALL_DIR/wjd"

# Update the user's shell startup file, guarded so repeated installs are safe.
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
        } >> "$rc_file"
    else
        {
            printf '\n# >>> wjd password >>>\n'
            printf 'case ":$PATH:" in\n'
            printf '  *":%s:"*) ;;\n' "$INSTALL_DIR"
            printf '  *) export PATH="%s:$PATH" ;;\n' "$INSTALL_DIR"
            printf 'esac\n'
            printf '# <<< wjd password <<<\n'
        } >> "$rc_file"
    fi
    say "Added $INSTALL_DIR to PATH in $rc_file (open a new shell or source it)."
}

update_path

if [ -x "$INSTALL_DIR/wjd" ]; then
    say "Version: $("$INSTALL_DIR/wjd" --version 2>/dev/null || printf 'wjd')"
fi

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

check_clipboard_helpers

say ""
say "Next steps:"
say "  1. Open a new terminal (or reload your shell startup file)."
say "  2. Initialize a vault:        wjd init"
say "  3. Add your first account:    wjd add github --gen"
say "  4. Install the browser bridge: wjd browser install"
say "  5. Load the printed extension folders in your browser(s)."
