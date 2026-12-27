//! Terminal styling, welcome banner, and small output helpers.

use std::env;
use std::io::{self, IsTerminal};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Once;

use crossterm::terminal;
use owo_colors::OwoColorize;

static ANSI_SUPPORTED: AtomicBool = AtomicBool::new(true);
static TERMINAL_INIT: Once = Once::new();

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
pub const CRYPTO_BADGE: &str = "Argon2id · HKDF-SHA256 · AES-256-GCM · Rust";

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
            .unwrap_or(false)
            && env::var_os("NO_COLOR").is_some();
        let term_dumb = env::var("TERM").map(|term| term == "dumb").unwrap_or(false);
        Self {
            enabled: is_terminal
                && ANSI_SUPPORTED.load(Ordering::Relaxed)
                && !no_color
                && !term_dumb,
        }
    }

    pub fn cyan(&self, text: &str) -> String {
        if self.enabled {
            text.cyan().to_string()
        } else {
            text.to_string()
        }
    }

    pub fn blue(&self, text: &str) -> String {
        if self.enabled {
            text.blue().to_string()
        } else {
            text.to_string()
        }
    }

    pub fn green(&self, text: &str) -> String {
        if self.enabled {
            text.green().to_string()
        } else {
            text.to_string()
        }
    }

    pub fn yellow(&self, text: &str) -> String {
        if self.enabled {
            text.yellow().to_string()
        } else {
            text.to_string()
        }
    }

    pub fn red(&self, text: &str) -> String {
        if self.enabled {
            text.red().to_string()
        } else {
            text.to_string()
        }
    }

    pub fn dim(&self, text: &str) -> String {
        if self.enabled {
            text.dimmed().to_string()
        } else {
            text.to_string()
        }
    }

    pub fn bold(&self, text: &str) -> String {
        if self.enabled {
            text.bold().to_string()
        } else {
            text.to_string()
        }
    }

    pub fn bold_cyan(&self, text: &str) -> String {
        if self.enabled {
            format!("\x1b[1;36m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn bold_green(&self, text: &str) -> String {
        if self.enabled {
            format!("\x1b[1;32m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn bold_yellow(&self, text: &str) -> String {
        if self.enabled {
            format!("\x1b[1;33m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn bold_red(&self, text: &str) -> String {
        if self.enabled {
            format!("\x1b[1;31m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn pill(&self, text: &str, kind: Pill) -> String {
        if !self.enabled {
            return text.to_string();
        }
        let code = match kind {
            Pill::Locked => "\x1b[1;97;41m",
            Pill::Unlocked => "\x1b[1;30;42m",
            Pill::Uninitialized => "\x1b[1;30;43m",
        };
        format!("{code} {text} \x1b[0m")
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
    for word in text.split_whitespace() {
        let word_len = word.chars().count();
        if current.is_empty() {
            if word_len <= width {
                current.push_str(word);
            } else {
                lines.push(fit_chars(word, width));
            }
        } else if current.chars().count() + 1 + word_len <= width {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(std::mem::take(&mut current));
            if word_len <= width {
                current.push_str(word);
            } else {
                lines.push(fit_chars(word, width));
            }
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

const COMMANDS: &[(&str, &str)] = &[
    ("init", "Create a new encrypted vault"),
    ("unlock [--ttl N]", "Unlock a timed session (minutes)"),
    ("lock", "Lock vault and wipe the session"),
    ("status", "Show vault and session status"),
    ("doctor", "Check permissions, clipboard, bridge"),
    ("add <name>", "Add or update an entry (--gen)"),
    ("get <name>", "Retrieve entry; copy password safely"),
    ("list [query]", "List matching accounts (no secrets)"),
    ("edit <name>", "Update metadata or rotate password"),
    ("rm <name>", "Delete an entry safely"),
    ("gen", "Generate passwords or passphrases"),
    ("audit", "Find weak, reused, or stale passwords"),
    ("backup", "Create an encrypted vault backup"),
    ("rekey", "Change master password atomically"),
    ("browser install", "Register the native messaging bridge"),
];

const QUICK_START: &str = "wjd init → wjd add github --gen → wjd get github → wjd lock";

pub fn print_banner(theme: &Theme, status: &VaultStatus) {
    let term_width = terminal_width();
    let compact = term_width < 48;
    let status_label = status.colorize(theme);

    if compact {
        println!(
            "{}",
            theme.bold_cyan(&format!("◆ wjd password  v{VERSION}"))
        );
        println!(
            "{}",
            theme.dim(&format!("Local zero-knowledge password manager · {AUTHOR}"))
        );
        println!("{}", theme.blue(GITHUB_URL));
        println!("{}", theme.cyan(CRYPTO_BADGE));
        println!("{}  {}", theme.dim("Status"), status_label);
        println!();
        let width = term_width.saturating_sub(2).max(20);
        for (command, description) in COMMANDS {
            println!("{}", theme.bold(command));
            println!("  {}", theme.dim(&fit_chars(description, width)));
        }
        println!();
        for line in wrap_chars(&format!("Quick start  {QUICK_START}"), width) {
            println!("{}", theme.dim(&line));
        }
        println!("{}", theme.dim("Help         wjd --help"));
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

    println!("{}", border("╭", "╮"));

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

    // Title
    let title_plain = format!("◆ wjd password  v{VERSION}");
    let title_colored = format!(
        "{}  {}",
        theme.bold_cyan("◆ wjd password"),
        theme.bold_green(&format!("v{VERSION}"))
    );
    styled_row(&title_plain, &title_colored);

    // Tagline + author
    let tagline_plain = format!("Local zero-knowledge password manager · by {AUTHOR}");
    let tagline_colored = format!(
        "{} · by {}",
        theme.dim("Local zero-knowledge password manager"),
        theme.bold(AUTHOR)
    );
    styled_row(&tagline_plain, &tagline_colored);

    // GitHub link
    let github_plain = format!("GitHub  {GITHUB_URL}");
    let github_colored = format!("{}  {}", theme.dim("GitHub"), theme.blue(GITHUB_URL));
    styled_row(&github_plain, &github_colored);

    row("", 0);

    // Crypto badge
    let badge_plain = format!("Crypto  {CRYPTO_BADGE}");
    let badge_colored = format!("{}  {}", theme.dim("Crypto"), theme.cyan(CRYPTO_BADGE));
    styled_row(&badge_plain, &badge_colored);

    // Live status pill. Colored pills include one leading and one trailing
    // space, so account for them when computing visible width.
    let status_plain = format!("Status  ● {}", status.label());
    let pill_padding = usize::from(theme.enabled) * 2;
    let status_fit_width = content_width.saturating_sub(pill_padding);
    let status_fitted = fit_chars(&status_plain, status_fit_width);
    if status_fitted == status_plain {
        let status_colored = format!("{}  {}", theme.dim("Status"), status_label);
        row(&status_colored, status_plain.chars().count() + pill_padding);
    } else {
        row(&status_fitted, status_fitted.chars().count());
    }

    println!("{}", border("├", "┤"));

    let command_width = COMMANDS
        .iter()
        .map(|(command, _)| command.chars().count())
        .max()
        .unwrap_or(10)
        .max(10)
        + 2;
    let description_width = content_width.saturating_sub(command_width);
    for (command, description) in COMMANDS {
        let command_padded = format!("{command:<command_width$}");
        let desc = fit_chars(description, description_width);
        let plain_len = command_width + desc.chars().count();
        let colored = format!("{}{}", theme.bold(&command_padded), theme.dim(&desc));
        row(&colored, plain_len);
    }

    println!("{}", border("├", "┤"));

    let quick_label = "Quick start  ";
    let quick_width = content_width.saturating_sub(quick_label.chars().count());
    let quick_lines = wrap_chars(QUICK_START, quick_width.max(10));
    for (index, line) in quick_lines.iter().enumerate() {
        if index == 0 {
            let plain_len = quick_label.chars().count() + line.chars().count();
            let colored = format!("{}{}", theme.dim(quick_label), theme.green(line));
            row(&colored, plain_len);
        } else {
            let plain_len = quick_label.chars().count() + line.chars().count();
            let colored = format!("{}{}", " ".repeat(quick_label.len()), theme.green(line));
            row(&colored, plain_len);
        }
    }
    let help_prefix = "Help         ";
    let help_plain = format!("{help_prefix}wjd --help");
    let help_colored = format!("{}{}", theme.dim(help_prefix), theme.bold("wjd --help"));
    row(&help_colored, help_plain.chars().count());

    println!("{}", border("╰", "╯"));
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
