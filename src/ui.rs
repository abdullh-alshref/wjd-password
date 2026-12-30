//! Terminal styling, welcome banner, and small output helpers.

use std::env;
use std::io::{self, IsTerminal};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Once;

use crossterm::terminal;

static ANSI_SUPPORTED: AtomicBool = AtomicBool::new(true);
static TERMINAL_INIT: Once = Once::new();

// Brand palette: obsidian black (#0b0d0c), dark forest green (#0f241b),
// warm brown (#5c3a21), and brass highlights chosen for strong contrast on
// dark terminals.
const PALETTE_OBSIDIAN: &str = "11;13;12";
const PALETTE_FOREST: &str = "15;36;27";
const PALETTE_BROWN: &str = "92;58;33";
const PALETTE_PARCHMENT: &str = "243;239;230";
const PALETTE_MUTED: &str = "169;184;172";
const PALETTE_BRASS: &str = "214;179;124";
const PALETTE_BRASS_BRIGHT: &str = "230;199;147";
const PALETTE_COPPER: &str = "199;154;99";
const PALETTE_GREEN: &str = "143;224;168";
const PALETTE_AMBER: &str = "231;195;106";
const PALETTE_RED: &str = "242;139;130";
const PILL_LOCKED: &str = "\x1b[1;38;2;255;180;171;48;2;92;58;33m";
const PILL_UNLOCKED: &str = "\x1b[1;38;2;143;224;168;48;2;15;36;27m";
const PILL_UNINITIALIZED: &str = "\x1b[1;38;2;11;13;12;48;2;231;195;106m";

/// Initialize terminal capabilities once at startup. On Windows this enables
/// Virtual Terminal processing; when that fails (or `NO_COLOR` is set), all
/// styling falls back to plain text and raw escape codes are never printed.
pub fn init_terminal() {
    TERMINAL_INIT.call_once(|| {
        let enabled = crate::platform::enable_virtual_terminal();
        ANSI_SUPPORTED.store(enabled, Ordering::Relaxed);
    });
}

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const AUTHOR: &str = "Abdullah Shaker";
pub const GITHUB_URL: &str = "https://github.com/abdullh-alshref";
pub const GITHUB_REPO_URL: &str = "https://github.com/abdullh-alshref/wjd-password";
pub const CRYPTO_STRIP: &str = "ARGON2ID • HKDF-SHA256 • AES-256-GCM • ZEROIZE";

/// Compile-time target triple label shown in the welcome screen.
pub fn build_target() -> &'static str {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64"),
    )))]
    {
        "custom-target"
    }
}

/// Non-secret diagnostics rendered under the live vault state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BannerDiagnostics {
    pub format: String,
    pub clipboard: String,
    pub storage: String,
}

impl Default for BannerDiagnostics {
    fn default() -> Self {
        Self {
            format: "unknown".to_string(),
            clipboard: "unknown".to_string(),
            storage: "unknown".to_string(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub enabled: bool,
}

impl Theme {
    pub fn stdout() -> Self {
        Self::for_stream(io::stdout().is_terminal())
    }

    pub fn stderr() -> Self {
        Self::for_stream(io::stderr().is_terminal())
    }

    pub fn plain() -> Self {
        Self { enabled: false }
    }

    fn for_stream(is_terminal: bool) -> Self {
        init_terminal();
        let no_color = env::var_os("NO_COLOR")
            .map(|value| !value.is_empty())
            .unwrap_or(false);
        let term_dumb = env::var("TERM").map(|term| term == "dumb").unwrap_or(false);
        Self {
            enabled: is_terminal
                && ANSI_SUPPORTED.load(Ordering::Relaxed)
                && !no_color
                && !term_dumb,
        }
    }

    fn fg(&self, rgb: &str, text: &str) -> String {
        if self.enabled {
            format!("\x1b[38;2;{rgb}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn bold_fg(&self, rgb: &str, text: &str) -> String {
        if self.enabled {
            format!("\x1b[1;38;2;{rgb}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn cyan(&self, text: &str) -> String {
        self.fg(PALETTE_BRASS, text)
    }

    pub fn blue(&self, text: &str) -> String {
        self.fg(PALETTE_COPPER, text)
    }

    pub fn green(&self, text: &str) -> String {
        self.fg(PALETTE_GREEN, text)
    }

    pub fn yellow(&self, text: &str) -> String {
        self.fg(PALETTE_AMBER, text)
    }

    pub fn red(&self, text: &str) -> String {
        self.fg(PALETTE_RED, text)
    }

    pub fn dim(&self, text: &str) -> String {
        self.fg(PALETTE_MUTED, text)
    }

    pub fn bold(&self, text: &str) -> String {
        self.bold_fg(PALETTE_PARCHMENT, text)
    }

    pub fn bold_cyan(&self, text: &str) -> String {
        self.bold_fg(PALETTE_BRASS_BRIGHT, text)
    }

    pub fn bold_green(&self, text: &str) -> String {
        self.bold_fg(PALETTE_GREEN, text)
    }

    pub fn bold_yellow(&self, text: &str) -> String {
        self.bold_fg(PALETTE_AMBER, text)
    }

    pub fn bold_red(&self, text: &str) -> String {
        self.bold_fg(PALETTE_RED, text)
    }

    pub fn pill(&self, text: &str, kind: Pill) -> String {
        if !self.enabled {
            return text.to_string();
        }
        let code = match kind {
            Pill::Locked => PILL_LOCKED,
            Pill::Unlocked => PILL_UNLOCKED,
            Pill::Uninitialized => PILL_UNINITIALIZED,
        };
        format!("{code} {text} \x1b[0m")
    }

    /// Bold wordmark on a dark forest-green badge (`#0f241b`).
    pub fn wordmark(&self, text: &str) -> String {
        if self.enabled {
            format!("\x1b[1;38;2;{PALETTE_BRASS_BRIGHT};48;2;{PALETTE_FOREST}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    /// Version badge on an obsidian badge (`#0b0d0c`).
    pub fn version_badge(&self, text: &str) -> String {
        if self.enabled {
            format!("\x1b[1;38;2;{PALETTE_GREEN};48;2;{PALETTE_OBSIDIAN}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    /// Section header badge in warm brown (`#5c3a21`).
    pub fn section(&self, text: &str) -> String {
        if self.enabled {
            format!("\x1b[1;38;2;{PALETTE_PARCHMENT};48;2;{PALETTE_BROWN}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Pill {
    Locked,
    Unlocked,
    Uninitialized,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultStatus {
    NotInitialized,
    Locked,
    Unlocked { remaining_secs: u64 },
}

impl VaultStatus {
    pub fn label(&self) -> String {
        match self {
            Self::NotInitialized => "NOT INITIALIZED".to_string(),
            Self::Locked => "LOCKED".to_string(),
            Self::Unlocked { remaining_secs } => {
                let minutes = remaining_secs / 60;
                let seconds = remaining_secs % 60;
                format!("UNLOCKED ({minutes}m {seconds:02}s left)")
            }
        }
    }

    pub fn pill_kind(&self) -> Pill {
        match self {
            Self::NotInitialized => Pill::Uninitialized,
            Self::Locked => Pill::Locked,
            Self::Unlocked { .. } => Pill::Unlocked,
        }
    }

    pub fn colorize(&self, theme: &Theme) -> String {
        let label = format!("● {}", self.label());
        theme.pill(&label, self.pill_kind())
    }
}

pub fn terminal_width() -> usize {
    if let Ok(columns) = env::var("COLUMNS") {
        if let Ok(width) = columns.trim().parse::<usize>() {
            if width >= 20 {
                return width;
            }
        }
    }
    terminal::size()
        .map(|(width, _)| width as usize)
        .unwrap_or(80)
        .max(20)
}

fn fit_chars(text: &str, width: usize) -> String {
    let count = text.chars().count();
    if count <= width {
        return text.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let mut out: String = text.chars().take(width.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn wrap_chars(text: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return vec![String::new()];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    let push_word = |word: &str, current: &mut String, lines: &mut Vec<String>| {
        let chars: Vec<char> = word.chars().collect();
        if chars.len() <= width {
            if current.is_empty() {
                current.extend(chars);
            } else if current.chars().count() + 1 + chars.len() <= width {
                current.push(' ');
                current.extend(chars);
            } else {
                lines.push(std::mem::take(current));
                current.extend(chars);
            }
            return;
        }
        if !current.is_empty() {
            lines.push(std::mem::take(current));
        }
        let mut index = 0usize;
        while index < chars.len() {
            let end = (index + width).min(chars.len());
            let chunk: String = chars[index..end].iter().collect();
            if end == chars.len() {
                current.push_str(&chunk);
            } else {
                lines.push(chunk);
            }
            index = end;
        }
    };
    for word in text.split_whitespace() {
        push_word(word, &mut current, &mut lines);
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}
const COMMAND_GROUPS: &[(&str, &[(&str, &str)])] = &[
    (
        "VAULT",
        &[
            ("init", "Create a new encrypted vault"),
            ("unlock [--ttl N]", "Unlock a timed session (minutes)"),
            ("lock", "Lock vault and wipe the session"),
            ("status", "Show vault and session status"),
        ],
    ),
    (
        "SECRETS",
        &[
            ("add <name>", "Add or update an entry (--gen)"),
            ("get <name>", "Retrieve entry; copy password safely"),
            ("list [query]", "List matching accounts (no secrets)"),
            ("edit <name>", "Update metadata or rotate password"),
            ("rm <name>", "Delete an entry safely"),
            ("gen", "Generate passwords or passphrases"),
        ],
    ),
    (
        "SECURITY",
        &[
            ("audit", "Find weak, reused, or stale passwords"),
            ("backup", "Create an encrypted vault backup"),
            ("rekey", "Change master password atomically"),
            ("doctor", "Check permissions, clipboard, bridge"),
        ],
    ),
    (
        "BRIDGE",
        &[("browser install", "Register the native messaging bridge")],
    ),
];

const BOOTSTRAP_STEPS: &[(&str, &str)] = &[
    ("01", "wjd init"),
    ("02", "wjd add <name> --gen"),
    ("03", "wjd get <name>"),
];

fn bootstrap_chain_plain() -> String {
    BOOTSTRAP_STEPS
        .iter()
        .map(|(number, command)| format!("{number} {command}"))
        .collect::<Vec<_>>()
        .join("  →  ")
}

fn bootstrap_chain_colored(theme: &Theme) -> String {
    BOOTSTRAP_STEPS
        .iter()
        .enumerate()
        .map(|(index, (number, command))| {
            let step = format!("{} {}", theme.bold_green(number), theme.bold(command));
            if index == 0 {
                step
            } else {
                format!("{}  {step}", theme.dim("→"))
            }
        })
        .collect::<Vec<_>>()
        .join("  ")
}

pub fn print_banner(theme: &Theme, status: &VaultStatus, diagnostics: &BannerDiagnostics) {
    let term_width = terminal_width();
    if term_width < 48 {
        print_compact_banner(theme, status, diagnostics, term_width);
        return;
    }

    let box_width = term_width.clamp(48, 76);
    let inner = box_width - 2;
    let content_width = inner.saturating_sub(2);
    let border = |left: &str, right: &str| {
        format!(
            "{}{}{}",
            theme.cyan(left),
            theme.cyan(&"─".repeat(inner)),
            theme.cyan(right)
        )
    };
    let row = |content: &str, visible_len: usize| {
        let padding = content_width.saturating_sub(visible_len);
        println!(
            "{} {}{} {}",
            theme.cyan("│"),
            content,
            " ".repeat(padding),
            theme.cyan("│")
        );
    };

    // Fit on visible plain text before applying ANSI styling, so colored text
    // is never truncated through an escape sequence and every row lines up.
    let styled_row = |plain: &str, colored: &str| {
        let fitted = fit_chars(plain, content_width);
        if fitted == plain {
            row(colored, plain.chars().count());
        } else {
            row(&fitted, fitted.chars().count());
        }
    };
    let labeled_row = |label: &str, value: &str, value_color: &dyn Fn(&str) -> String| {
        let padded = format!("{label:<10}");
        let plain = format!("{padded}{value}");
        let colored = format!("{}{}", theme.dim(&padded), value_color(value));
        styled_row(&plain, &colored);
    };
    let section_row = |name: &str| {
        let badge = format!(" {name} ");
        styled_row(&badge, &theme.section(&badge));
    };

    println!("{}", border("┌", "┐"));

    // Header: WJD wordmark, version badge, target, and repository link.
    let mark = " WJD ";
    let version = format!(" v{VERSION} ");
    let header_plain = format!("{mark} {}  {version}", "password");
    let header_colored = format!(
        "{} {}  {}",
        theme.wordmark(mark),
        theme.bold("password"),
        theme.version_badge(&version)
    );
    styled_row(&header_plain, &header_colored);

    styled_row(
        "Zero-knowledge password manager · by Abdullah Shaker",
        &format!(
            "{} · by {}",
            theme.dim("Zero-knowledge password manager"),
            theme.bold(AUTHOR)
        ),
    );
    let build_plain = format!("Build  {}", build_target());
    let build_colored = format!("{}  {}", theme.dim("Build"), theme.bold(build_target()));
    styled_row(&build_plain, &build_colored);
    let repo_plain = format!("Repo   {GITHUB_REPO_URL}");
    let repo_colored = format!("{}   {}", theme.dim("Repo"), theme.blue(GITHUB_REPO_URL));
    styled_row(&repo_plain, &repo_colored);

    row("", 0);
    let crypto_plain = format!("Crypto {CRYPTO_STRIP}");
    let crypto_colored = format!("{} {}", theme.dim("Crypto"), theme.cyan(CRYPTO_STRIP));
    styled_row(&crypto_plain, &crypto_colored);

    println!("{}", border("├", "┤"));

    // Live vault state and non-secret diagnostics.
    let status_plain = format!("{:<10}● {}", "Status", status.label());
    let pill_padding = usize::from(theme.enabled) * 2;
    let status_fit_width = content_width.saturating_sub(pill_padding);
    let status_fitted = fit_chars(&status_plain, status_fit_width);
    if status_fitted == status_plain {
        let status_colored = format!(
            "{}{}",
            theme.dim(&format!("{:<10}", "Status")),
            status.colorize(theme)
        );
        row(&status_colored, status_plain.chars().count() + pill_padding);
    } else {
        row(&status_fitted, status_fitted.chars().count());
    }
    labeled_row("Format", &diagnostics.format, &|value| theme.cyan(value));
    labeled_row("Clipboard", &diagnostics.clipboard, &|value| {
        theme.green(value)
    });
    labeled_row("Storage", &diagnostics.storage, &|value| theme.blue(value));

    println!("{}", border("├", "┤"));

    // Grouped command matrix.
    let max_command = COMMAND_GROUPS
        .iter()
        .flat_map(|(_, commands)| commands.iter())
        .map(|(command, _)| command.chars().count())
        .max()
        .unwrap_or(10);
    let command_width = max_command + 2;
    let description_width = content_width.saturating_sub(2 + command_width);
    for (group_index, (group, commands)) in COMMAND_GROUPS.iter().enumerate() {
        if group_index > 0 {
            row("", 0);
        }
        section_row(group);
        for (command, description) in commands.iter() {
            let fitted_description = fit_chars(description, description_width);
            let command_padded = format!("{command:<command_width$}");
            let plain = format!("  {command_padded}{fitted_description}");
            let plain_len = plain.chars().count();
            let colored = format!(
                "  {}{}",
                theme.bold(&command_padded),
                theme.dim(&fitted_description)
            );
            row(&colored, plain_len);
        }
    }

    println!("{}", border("├", "┤"));

    // 3-step bootstrap.
    section_row("GET STARTED");
    let chain_plain = bootstrap_chain_plain();
    if chain_plain.chars().count() <= content_width {
        row(&bootstrap_chain_colored(theme), chain_plain.chars().count());
    } else {
        for (number, command) in BOOTSTRAP_STEPS {
            let plain = format!("{number} {command}");
            let colored = format!("{} {}", theme.bold_green(number), theme.bold(command));
            row(&colored, plain.chars().count());
        }
    }
    let help_plain = "Help   wjd --help";
    let help_colored = format!("{}   {}", theme.dim("Help"), theme.bold("wjd --help"));
    styled_row(help_plain, &help_colored);

    println!("{}", border("└", "┘"));
}

fn print_wrapped_compact(theme: &Theme, label: &str, value: &str, width: usize) {
    let width = width.max(12);
    let lines = wrap_chars(&format!("{label}  {value}"), width);
    for line in lines {
        println!("{}", theme.dim(&line));
    }
}

fn print_compact_banner(
    theme: &Theme,
    status: &VaultStatus,
    diagnostics: &BannerDiagnostics,
    width: usize,
) {
    let width = width.max(20);
    println!("{}", theme.bold_cyan(&format!("WJD  v{VERSION}")));
    for line in wrap_chars(
        &format!("Local zero-knowledge password manager · by {AUTHOR}"),
        width,
    ) {
        println!("{}", theme.dim(&line));
    }
    print_wrapped_compact(theme, "Build", build_target(), width);
    for line in wrap_chars(&format!("Repo {GITHUB_REPO_URL}"), width) {
        println!("{}", theme.blue(&line));
    }
    for line in wrap_chars(CRYPTO_STRIP, width) {
        println!("{}", theme.cyan(&line));
    }

    println!();
    let status_plain = format!("Status  ● {}", status.label());
    let pill_extra = usize::from(theme.enabled) * 2;
    if status_plain.chars().count() + pill_extra <= width {
        println!("{}  {}", theme.dim("Status"), status.colorize(theme));
    } else {
        for line in wrap_chars(&status_plain, width) {
            println!("{}", theme.bold(&line));
        }
    }
    print_wrapped_compact(theme, "Format", &diagnostics.format, width);
    print_wrapped_compact(theme, "Clipboard", &diagnostics.clipboard, width);
    print_wrapped_compact(theme, "Storage", &diagnostics.storage, width);

    for (group, commands) in COMMAND_GROUPS {
        println!();
        println!("{}", theme.section(&format!(" {group} ")));
        for (command, description) in commands.iter() {
            println!("  {}", theme.bold(command));
            for line in wrap_chars(description, width.saturating_sub(4).max(10)) {
                println!("    {}", theme.dim(&line));
            }
        }
    }

    println!();
    println!("{}", theme.section(" GET STARTED "));
    for (number, command) in BOOTSTRAP_STEPS {
        println!("{} {}", theme.bold_green(number), theme.bold(command));
    }
    println!("{}", theme.bold("Help  wjd --help"));
}

pub fn print_ok(theme: &Theme, message: &str) {
    println!("{} {}", theme.green("✓"), message);
}

pub fn print_warn(theme: &Theme, message: &str) {
    println!("{} {}", theme.yellow("!"), message);
}

pub fn print_error(theme: &Theme, message: &str) {
    eprintln!("{} {}", theme.red("✗"), message);
}

pub fn print_table(theme: &Theme, headers: &[&str], rows: &[Vec<String>]) {
    if rows.is_empty() {
        return;
    }
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            if index < widths.len() {
                widths[index] = widths[index].max(cell.chars().count());
            }
        }
    }
    let header_line = headers
        .iter()
        .enumerate()
        .map(|(index, header)| format!("{header:<width$}", width = widths[index]))
        .collect::<Vec<_>>()
        .join("  ");
    println!("{}", theme.bold(&header_line));
    let divider = widths
        .iter()
        .map(|width| "─".repeat(*width))
        .collect::<Vec<_>>()
        .join("  ");
    println!("{}", theme.dim(&divider));
    for row in rows {
        let line = row
            .iter()
            .enumerate()
            .map(|(index, cell)| format!("{cell:<width$}", width = widths[index]))
            .collect::<Vec<_>>()
            .join("  ");
        println!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_uses_brand_palette_and_respects_plain_mode() {
        let theme = Theme { enabled: true };
        assert_eq!(theme.cyan("x"), "\x1b[38;2;214;179;124mx\x1b[0m");
        assert_eq!(theme.blue("x"), "\x1b[38;2;199;154;99mx\x1b[0m");
        assert_eq!(theme.green("x"), "\x1b[38;2;143;224;168mx\x1b[0m");
        assert_eq!(theme.yellow("x"), "\x1b[38;2;231;195;106mx\x1b[0m");
        assert_eq!(theme.red("x"), "\x1b[38;2;242;139;130mx\x1b[0m");
        assert_eq!(theme.dim("x"), "\x1b[38;2;169;184;172mx\x1b[0m");
        assert_eq!(theme.bold("x"), "\x1b[1;38;2;243;239;230mx\x1b[0m");
        assert_eq!(theme.bold_cyan("x"), "\x1b[1;38;2;230;199;147mx\x1b[0m");
        assert_eq!(
            theme.pill("LOCKED", Pill::Locked),
            "\x1b[1;38;2;255;180;171;48;2;92;58;33m LOCKED \x1b[0m"
        );
        assert_eq!(
            theme.pill("UNLOCKED", Pill::Unlocked),
            "\x1b[1;38;2;143;224;168;48;2;15;36;27m UNLOCKED \x1b[0m"
        );
        assert_eq!(
            theme.pill("NOT INITIALIZED", Pill::Uninitialized),
            "\x1b[1;38;2;11;13;12;48;2;231;195;106m NOT INITIALIZED \x1b[0m"
        );
        assert_eq!(
            theme.wordmark(" WJD "),
            "\x1b[1;38;2;230;199;147;48;2;15;36;27m WJD \x1b[0m"
        );
        assert_eq!(
            theme.version_badge(" v0.6.1 "),
            "\x1b[1;38;2;143;224;168;48;2;11;13;12m v0.6.1 \x1b[0m"
        );
        assert_eq!(
            theme.section(" VAULT "),
            "\x1b[1;38;2;243;239;230;48;2;92;58;33m VAULT \x1b[0m"
        );

        let plain = Theme::plain();
        for styled in [
            plain.cyan("x"),
            plain.blue("x"),
            plain.green("x"),
            plain.yellow("x"),
            plain.red("x"),
            plain.dim("x"),
            plain.bold("x"),
            plain.bold_cyan("x"),
            plain.bold_green("x"),
            plain.bold_yellow("x"),
            plain.bold_red("x"),
            plain.pill("LOCKED", Pill::Locked),
            plain.wordmark(" WJD "),
            plain.version_badge(" v0.6.1 "),
            plain.section(" VAULT "),
        ] {
            assert!(!styled.contains('\u{1b}'));
        }
        assert_eq!(plain.pill("LOCKED", Pill::Locked), "LOCKED");
        assert!(!Theme::for_stream(false).enabled);
    }

    #[test]
    fn wrapping_preserves_long_tokens_and_bootstrap_chain_is_complete() {
        let wrapped = wrap_chars("Repo https://github.com/abdullh-alshref/wjd-password", 20);
        assert!(wrapped.iter().all(|line| line.chars().count() <= 20));
        assert_eq!(
            wrapped.join(""),
            "Repohttps://github.com/abdullh-alshref/wjd-password"
        );
        let chain = bootstrap_chain_plain();
        for needle in [
            "01 wjd init",
            "02 wjd add <name> --gen",
            "03 wjd get <name>",
        ] {
            assert!(chain.contains(needle), "{chain}");
        }
    }
}
