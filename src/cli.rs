//! Command-line interface for `wjd password`.

use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::browser;
use crate::clipboard;
use crate::crypto::{self, CryptoError, DerivedKeys, KdfParams, SALT_LEN};
use crate::error::{Error, Result};
use crate::generator::{
    self, password_strength, strength_bar, PasswordOptions, DEFAULT_LENGTH, DEFAULT_WORDS,
};
use crate::guide;
use crate::native_host;
use crate::platform;
use crate::storage::{self, DataPaths, Entry, Vault};
use crate::ui::{self, Theme, VaultStatus, VERSION};

const DEFAULT_SESSION_MINUTES: u64 = 5;
const DEFAULT_AUDIT_DAYS: i64 = 90;
const TTY_UNLOCK_ATTEMPTS: usize = 3;
const UNLOCK_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(250);
const MAX_ENTRY_NAME_CHARS: usize = 128;
const MAX_USERNAME_CHARS: usize = 512;
const MAX_PASSWORD_CHARS: usize = 4096;
const MAX_URL_CHARS: usize = 2048;
const MAX_NOTES_CHARS: usize = 20_000;
const MAX_TAG_CHARS: usize = 64;
const MAX_SEPARATOR_CHARS: usize = 8;

#[derive(Parser, Debug)]
#[command(
    name = "wjd",
    version,
    about = "wjd password — local zero-knowledge CLI password manager",
    long_about = "wjd password is a local, zero-knowledge password manager with an encrypted vault, timed unlock sessions, secure clipboard handling, and a browser extension native bridge."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Create a new encrypted vault
    Init(InitArgs),
    /// Unlock a timed session so commands skip the master prompt
    Unlock(UnlockArgs),
    /// Lock the vault and wipe the active session
    Lock,
    /// Show vault and session status
    Status(StatusArgs),
    /// Print remaining session seconds (empty when locked) for shell prompts
    SessionTtl,
    /// Print an opt-in shell integration snippet (Bash prompt timer)
    ShellInit(ShellInitArgs),
    /// Check permissions, vault format, clipboard, and browser bridge
    Doctor,
    /// Add or update a credential entry
    Add(AddArgs),
    /// Show an entry and copy its password safely
    Get(GetArgs),
    /// List saved accounts without revealing passwords
    #[command(alias = "ls")]
    List(ListArgs),
    /// Edit metadata or rotate an entry's password
    #[command(alias = "update")]
    Edit(EditArgs),
    /// Remove a saved entry
    #[command(aliases = ["remove", "delete"])]
    Rm(RmArgs),
    /// Generate strong passwords or word passphrases
    Gen(GenArgs),
    /// Find weak, reused, or stale passwords
    Audit(AuditArgs),
    /// Create an encrypted timestamped backup
    Backup(BackupArgs),
    /// Change the master password and re-encrypt the vault atomically
    Rekey,
    /// Install and manage the local browser extension bridge
    #[command(alias = "bridge")]
    Browser(BrowserArgs),
    /// Speak the browser native messaging protocol on stdin/stdout
    NativeHost(NativeHostArgs),
}

#[derive(Args, Debug)]
struct InitArgs {
    /// Do not open the offline quick-start guide after initializing
    #[arg(long)]
    no_open: bool,
}

#[derive(Args, Debug)]
struct UnlockArgs {
    /// Session lifetime in minutes
    #[arg(short = 't', long = "ttl", value_name = "MINUTES", default_value_t = DEFAULT_SESSION_MINUTES)]
    ttl: u64,
}

#[derive(Args, Debug)]
struct StatusArgs {
    /// Machine-readable JSON output
    #[arg(long, conflicts_with = "compact")]
    json: bool,
    /// Single-line, path-free status output (no colors)
    #[arg(long, conflicts_with = "json")]
    compact: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ShellKind {
    Bash,
}

#[derive(Args, Debug)]
struct ShellInitArgs {
    /// Shell syntax to emit
    #[arg(value_enum, default_value = "bash")]
    shell: ShellKind,
}

#[derive(Args, Clone, Debug)]
struct GenOptions {
    /// Password length
    #[arg(short = 'l', long = "length", value_name = "N", default_value_t = DEFAULT_LENGTH)]
    length: usize,
    /// Exclude symbols
    #[arg(long)]
    no_symbols: bool,
    /// Exclude digits
    #[arg(long)]
    no_digits: bool,
    /// Exclude uppercase letters
    #[arg(long)]
    no_upper: bool,
    /// Exclude lowercase letters
    #[arg(long)]
    no_lower: bool,
    /// Avoid ambiguous characters such as O/0, l/1, I
    #[arg(long)]
    avoid_ambiguous: bool,
    /// Generate a word passphrase
    #[arg(long)]
    passphrase: bool,
    /// Number of words in a passphrase (implies --passphrase)
    #[arg(long, value_name = "N")]
    words: Option<usize>,
    /// Passphrase word separator
    #[arg(long, default_value = "-", value_name = "SEP")]
    separator: String,
    /// Capitalize passphrase words
    #[arg(long)]
    capitalize: bool,
}

#[derive(Args, Debug)]
struct AddArgs {
    /// Service or account name
    name: String,
    /// Username or email
    #[arg(short = 'u', long)]
    username: Option<String>,
    /// Website URL
    #[arg(long)]
    url: Option<String>,
    /// Free-form notes
    #[arg(long)]
    notes: Option<String>,
    /// Tag (repeatable)
    #[arg(short = 't', long = "tag")]
    tag: Vec<String>,
    /// Comma-separated tags
    #[arg(long = "tags")]
    tags: Option<String>,
    /// Generate a strong password
    #[arg(long = "gen")]
    gen: bool,
    /// Prompt for a password instead of generating one
    #[arg(long)]
    manual: bool,
    /// When updating an existing entry, keep its current password
    #[arg(long)]
    keep_password: bool,
    /// Update an existing entry without confirmation
    #[arg(long)]
    force: bool,
    /// Do not copy the password to the clipboard
    #[arg(long)]
    no_copy: bool,
    #[command(flatten)]
    generator: GenOptions,
}

#[derive(Args, Debug)]
struct GetArgs {
    /// Service or account name
    name: String,
    /// Also copy the password when using --show
    #[arg(long)]
    copy: bool,
    /// Print the password to the terminal
    #[arg(long)]
    show: bool,
    /// Print a single field without formatting
    #[arg(long, value_parser = ["username", "password", "url", "notes", "tags"])]
    field: Option<String>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum SortKey {
    Name,
    Updated,
    Created,
    Strength,
}

#[derive(Args, Debug)]
struct ListArgs {
    /// Optional case-insensitive filter across name, username, URL, notes, and tags
    query: Option<String>,
    /// Only entries with this tag
    #[arg(long)]
    tag: Option<String>,
    /// Sort order
    #[arg(long, value_enum, default_value = "name")]
    sort: SortKey,
    /// Reverse sort order
    #[arg(long)]
    reverse: bool,
    /// Show URL, created date, and password age
    #[arg(short = 'v', long)]
    verbose: bool,
    /// Machine-readable JSON output (no passwords)
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct EditArgs {
    /// Service or account name
    name: String,
    /// New username
    #[arg(short = 'u', long)]
    username: Option<String>,
    /// New URL
    #[arg(long)]
    url: Option<String>,
    /// New notes
    #[arg(long)]
    notes: Option<String>,
    /// Tag to set (repeatable; replaces existing tags)
    #[arg(short = 't', long = "tag")]
    tag: Vec<String>,
    /// Comma-separated tags to set
    #[arg(long = "tags")]
    tags: Option<String>,
    /// Remove all tags
    #[arg(long)]
    clear_tags: bool,
    /// Generate and set a new password
    #[arg(long)]
    generate: bool,
    /// Prompt for a new password
    #[arg(long)]
    manual: bool,
    /// Do not copy the new password to the clipboard
    #[arg(long)]
    no_copy: bool,
    #[command(flatten)]
    generator: GenOptions,
}

#[derive(Args, Debug)]
struct RmArgs {
    /// Service or account name
    name: String,
    /// Skip confirmation
    #[arg(short = 'y', long)]
    yes: bool,
}

#[derive(Args, Debug)]
struct GenArgs {
    /// Password length (legacy positional form)
    #[arg(value_name = "LENGTH")]
    length_pos: Option<usize>,
    /// Number of passwords to generate (1-100)
    #[arg(short = 'n', long, default_value_t = 1)]
    count: usize,
    /// Do not copy the password to the clipboard
    #[arg(long)]
    no_copy: bool,
    #[command(flatten)]
    generator: GenOptions,
}

#[derive(Args, Debug)]
struct AuditArgs {
    /// Flag passwords older than this many days
    #[arg(long, default_value_t = DEFAULT_AUDIT_DAYS)]
    days: i64,
    /// Machine-readable JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct BackupArgs {
    /// Backup directory (default: <data dir>/backups)
    #[arg(long)]
    dir: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct NativeHostArgs {
    /// Browser-supplied origin arguments
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "BROWSER_ARGS"
    )]
    args: Vec<String>,
}

#[derive(Args, Debug)]
struct BrowserSelect {
    /// Browser to configure (repeatable; accepts chrome, chromium, edge, brave, firefox, all)
    #[arg(long = "browser", value_name = "BROWSER")]
    browsers: Vec<String>,
    /// Select Chrome, Chromium, Edge, Brave, and Firefox
    #[arg(long = "all")]
    all: bool,
    /// Select Chrome
    #[arg(long)]
    chrome: bool,
    /// Select Chromium
    #[arg(long)]
    chromium: bool,
    /// Select Microsoft Edge
    #[arg(long)]
    edge: bool,
    /// Select Brave
    #[arg(long)]
    brave: bool,
    /// Select Firefox
    #[arg(long)]
    firefox: bool,
}

impl BrowserSelect {
    fn selection(&self) -> Option<Vec<String>> {
        let mut selected = Vec::new();
        if self.all {
            selected.push("all".to_string());
        }
        if self.chrome {
            selected.push("chrome".to_string());
        }
        if self.chromium {
            selected.push("chromium".to_string());
        }
        if self.edge {
            selected.push("edge".to_string());
        }
        if self.brave {
            selected.push("brave".to_string());
        }
        if self.firefox {
            selected.push("firefox".to_string());
        }
        selected.extend(self.browsers.iter().cloned());
        if selected.is_empty() {
            None
        } else {
            Some(selected)
        }
    }
}

#[derive(Args, Debug)]
struct BrowserBuildArgs {
    /// Output directory (default: dist)
    #[arg(long, default_value = "dist", value_name = "DIR")]
    output: PathBuf,
}

#[derive(Args, Debug)]
struct BrowserArgs {
    #[command(subcommand)]
    action: BrowserAction,
}

#[derive(Subcommand, Debug)]
enum BrowserAction {
    /// Install the native messaging host and extension builds
    Install(BrowserSelect),
    /// Show browser bridge install status
    Status(BrowserSelect),
    /// Remove installed native host manifests and registry entries
    Uninstall(BrowserSelect),
    /// Build Chromium and Firefox extension folders
    Build(BrowserBuildArgs),
}

type EntryUpdate = Box<dyn FnOnce(&mut Entry)>;

struct UnlockedVault {
    vault: Vault,
    keys: DerivedKeys,
    salt: [u8; SALT_LEN],
    params: KdfParams,
}

impl UnlockedVault {
    fn save(&mut self, paths: &DataPaths) -> Result<()> {
        storage::save_vault_with_keys(paths, &mut self.vault, &self.keys, self.salt, self.params)
    }
}

fn has_tag_args(tag: &[String], tags: &Option<String>, clear_tags: bool) -> bool {
    !tag.is_empty() || tags.is_some() || clear_tags
}

fn collect_tags(tag: &[String], tags: &Option<String>) -> Vec<String> {
    let mut result: Vec<String> = Vec::new();
    for value in tag {
        result.push(value.clone());
    }
    if let Some(comma) = tags {
        for value in comma.split(',') {
            result.push(value.to_string());
        }
    }
    let mut cleaned: Vec<String> = result
        .into_iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect();
    cleaned.sort();
    cleaned.dedup();
    cleaned
}

fn validate_entry_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::msg("Service name cannot be empty."));
    }
    if trimmed.chars().count() > MAX_ENTRY_NAME_CHARS {
        return Err(Error::msg(format!(
            "Service name is too long (maximum {MAX_ENTRY_NAME_CHARS} characters)."
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(Error::msg(
            "Service name must not contain control characters or newlines.",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_single_line(field: &str, value: &str, max_chars: usize) -> Result<()> {
    if value.chars().count() > max_chars {
        return Err(Error::msg(format!(
            "{field} is too long (maximum {max_chars} characters)."
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(Error::msg(format!(
            "{field} must not contain control characters or newlines."
        )));
    }
    Ok(())
}

fn validate_notes(value: &str) -> Result<()> {
    if value.chars().count() > MAX_NOTES_CHARS {
        return Err(Error::msg(format!(
            "Notes are too long (maximum {MAX_NOTES_CHARS} characters)."
        )));
    }
    if value
        .chars()
        .any(|ch| ch != '\n' && ch != '\t' && ch.is_control())
    {
        return Err(Error::msg(
            "Notes must not contain control characters other than newlines and tabs.",
        ));
    }
    Ok(())
}

fn validate_tags(tags: &[String]) -> Result<()> {
    for tag in tags {
        if tag.chars().count() > MAX_TAG_CHARS {
            return Err(Error::msg(format!(
                "Tag '{}' is too long (maximum {MAX_TAG_CHARS} characters).",
                truncate_chars(tag, 24)
            )));
        }
        if tag.chars().any(char::is_control) {
            return Err(Error::msg(
                "Tags must not contain control characters or newlines.",
            ));
        }
    }
    Ok(())
}

fn edit_distance(left: &str, right: &str) -> usize {
    let a: Vec<char> = left.chars().take(MAX_ENTRY_NAME_CHARS).collect();
    let b: Vec<char> = right.chars().take(MAX_ENTRY_NAME_CHARS).collect();
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        current[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let substitution = previous[j] + usize::from(ca != cb);
            current[j + 1] = substitution.min(previous[j + 1] + 1).min(current[j] + 1);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[b.len()]
}

fn suggest_entry<'a>(
    name: &str,
    entries: &'a std::collections::BTreeMap<String, Entry>,
) -> Option<&'a str> {
    let needle = name.to_lowercase();
    let needle_len = needle.chars().count();
    let threshold = match needle_len {
        0..=4 => 1,
        5..=8 => 2,
        _ => 3,
    };
    entries
        .keys()
        .filter_map(|candidate| {
            let lowered = candidate.to_lowercase();
            let distance = edit_distance(&needle, &lowered);
            let contains = needle_len >= 3
                && lowered.chars().count() >= 3
                && (lowered.contains(&needle) || needle.contains(&lowered));
            (distance <= threshold || contains).then_some((distance, candidate))
        })
        .min_by(|left, right| {
            left.0
                .cmp(&right.0)
                .then_with(|| left.1.to_lowercase().cmp(&right.1.to_lowercase()))
        })
        .map(|(_, candidate)| candidate.as_str())
}

fn missing_entry_error(name: &str, entries: &std::collections::BTreeMap<String, Entry>) -> Error {
    let mut message = format!("Entry '{name}' not found.");
    if let Some(suggestion) = suggest_entry(name, entries) {
        message.push_str(&format!(" Did you mean '{suggestion}'?"));
    } else if entries.is_empty() {
        message.push_str(" Add one with: wjd add <name> --gen");
    }
    Error::msg(message)
}

fn is_tty() -> bool {
    io::stdin().is_terminal()
}

/// Read a secret without echoing it when attached to a terminal. When input
/// is piped (for scripting/tests), read a line from stdin instead of touching
/// the terminal device, while still never accepting secrets as CLI arguments.
fn prompt_secret(prompt: &str) -> Result<Zeroizing<String>> {
    if is_tty() {
        let value = rpassword::prompt_password(prompt)
            .map_err(|err| Error::msg(format!("Could not read password: {err}")))?;
        Ok(Zeroizing::new(value))
    } else {
        let mut line = String::new();
        let read = io::stdin().read_line(&mut line)?;
        if read == 0 {
            return Err(Error::msg(format!(
                "No input provided for {}.",
                prompt.trim_end_matches([':', ' '])
            )));
        }
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        Ok(Zeroizing::new(line))
    }
}

fn read_optional_secret_line() -> Result<Option<Zeroizing<String>>> {
    let mut line = String::new();
    let read = io::stdin().read_line(&mut line)?;
    if read == 0 {
        return Ok(None);
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(Some(Zeroizing::new(line)))
}

fn prompt_line(prompt: &str) -> Result<String> {
    if is_tty() {
        print!("{prompt}");
        io::stdout().flush()?;
    }
    let mut line = String::new();
    let read = io::stdin().read_line(&mut line)?;
    if read == 0 {
        return Ok(String::new());
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

fn confirm(prompt: &str, default_yes: bool) -> Result<bool> {
    if !is_tty() {
        return Ok(false);
    }
    let suffix = if default_yes { " [Y/n]: " } else { " [y/N]: " };
    print!("{prompt}{suffix}");
    io::stdout().flush()?;
    let mut line = String::new();
    let read = io::stdin().read_line(&mut line)?;
    if read == 0 {
        return Ok(default_yes);
    }
    let answer = line.trim().to_ascii_lowercase();
    if answer.is_empty() {
        Ok(default_yes)
    } else {
        Ok(answer == "y" || answer == "yes")
    }
}

fn ask_new_master(prompt: &str) -> Result<Zeroizing<String>> {
    let first = prompt_secret(prompt)?;
    if first.is_empty() {
        return Err(Error::msg("Master password cannot be empty."));
    }
    if first.chars().any(char::is_control) {
        return Err(Error::msg(
            "Master password must not contain control characters.",
        ));
    }
    if is_tty() {
        let second = prompt_secret("Confirm Master Password: ")?;
        if *first != *second {
            return Err(Error::msg("Passwords do not match."));
        }
    } else if let Some(second) = read_optional_secret_line()? {
        if *first != *second {
            return Err(Error::msg("Passwords do not match."));
        }
    }
    generator::validate_master_password(&first)?;
    Ok(first)
}

fn ask_manual_password() -> Result<Zeroizing<String>> {
    let first = prompt_secret("Password: ")?;
    if first.is_empty() {
        return Err(Error::msg("Password cannot be empty."));
    }
    if first.chars().count() > MAX_PASSWORD_CHARS {
        return Err(Error::msg(format!(
            "Password is too long (maximum {MAX_PASSWORD_CHARS} characters)."
        )));
    }
    if first.chars().any(char::is_control) {
        return Err(Error::msg("Password must not contain control characters."));
    }
    if is_tty() {
        let second = prompt_secret("Confirm Password: ")?;
        if *first != *second {
            return Err(Error::msg("Passwords do not match."));
        }
    }
    Ok(first)
}

fn generate_from_options(options: &GenOptions) -> Result<String> {
    if options.passphrase || options.words.is_some() {
        if options.separator.chars().count() > MAX_SEPARATOR_CHARS {
            return Err(Error::msg(format!(
                "Passphrase separator is too long (maximum {MAX_SEPARATOR_CHARS} characters)."
            )));
        }
        if options.separator.chars().any(char::is_control) {
            return Err(Error::msg(
                "Passphrase separator must not contain control characters.",
            ));
        }
        let words = options.words.unwrap_or(DEFAULT_WORDS);
        generator::generate_passphrase(words, &options.separator, options.capitalize)
    } else {
        generator::generate_password(&PasswordOptions {
            length: options.length,
            use_lower: !options.no_lower,
            use_upper: !options.no_upper,
            use_digits: !options.no_digits,
            use_symbols: !options.no_symbols,
            avoid_ambiguous: options.avoid_ambiguous,
        })
    }
}

fn vault_status(paths: &DataPaths) -> VaultStatus {
    if !storage::vault_exists(paths) {
        return VaultStatus::NotInitialized;
    }
    match storage::get_active_session(paths) {
        Ok(Some(session)) if session.remaining_seconds() > 0 => VaultStatus::Unlocked {
            remaining_secs: session.remaining_seconds(),
        },
        _ => VaultStatus::Locked,
    }
}

fn banner_diagnostics(paths: &DataPaths) -> ui::BannerDiagnostics {
    let initialized = storage::vault_exists(paths);
    let format = if initialized {
        storage::inspect_vault(paths)
            .map(|info| info.format.label().to_string())
            .unwrap_or_else(|_| "unreadable".to_string())
    } else {
        "not initialized".to_string()
    };
    let clipboard = clipboard::backend_label().to_string();
    let dir_permissions = platform::permission_summary(&paths.data_dir, true);
    let storage = if initialized {
        let vault_permissions = platform::permission_summary(&paths.vault_path, false);
        format!("dir {dir_permissions} · vault {vault_permissions}")
    } else {
        format!("dir {dir_permissions} · vault —")
    };
    ui::BannerDiagnostics {
        format,
        clipboard,
        storage,
    }
}

fn print_banner(paths: &DataPaths) {
    let theme = Theme::stdout();
    let status = vault_status(paths);
    let diagnostics = banner_diagnostics(paths);
    ui::print_banner(&theme, &status, &diagnostics);
}

fn unlock_vault(paths: &DataPaths) -> Result<UnlockedVault> {
    if !storage::vault_exists(paths) {
        return Err(Error::msg("Vault not found. Run: wjd init"));
    }
    if let Ok(Some(session)) = storage::get_active_session(paths) {
        let opened = storage::read_vault_blob(paths)
            .and_then(|blob| Ok(crypto::open_with_keys(&blob, &session.keys)?))
            .and_then(|opened| {
                let vault = storage::parse_vault_plaintext(&opened.plaintext)?;
                Ok((vault, opened.salt, opened.params))
            });
        match opened {
            Ok((vault, salt, params)) => {
                return Ok(UnlockedVault {
                    vault,
                    keys: session.keys,
                    salt,
                    params,
                })
            }
            Err(_) => {
                let _ = storage::clear_session(paths);
            }
        }
    }

    let theme = Theme::stderr();
    let attempts = if is_tty() { TTY_UNLOCK_ATTEMPTS } else { 1 };
    for attempt in 0..attempts {
        let password = prompt_secret("Master Password: ")?;
        match storage::load_vault_with_password(paths, &password) {
            Ok(loaded) => {
                return Ok(UnlockedVault {
                    vault: loaded.vault,
                    keys: loaded.keys,
                    salt: loaded.salt,
                    params: loaded.params,
                })
            }
            Err(Error::Crypto(CryptoError::AuthenticationFailed)) => {
                if attempt + 1 < attempts {
                    ui::print_error(
                        &theme,
                        "Invalid master password or vault was tampered with.",
                    );
                    std::thread::sleep(UNLOCK_RETRY_DELAY);
                    continue;
                }
                return Err(Error::msg(
                    "Invalid master password or vault was tampered with.",
                ));
            }
            Err(err) => return Err(err),
        }
    }
    Err(Error::msg("Authentication failed."))
}

fn strength_badge(theme: &Theme, password: &str) -> String {
    let info = password_strength(password);
    let colored = match info.score {
        0 | 1 => theme.red(info.label),
        2 => theme.yellow(info.label),
        3 => theme.green(info.label),
        _ => theme.cyan(info.label),
    };
    format!(
        "{colored} {} {} bits",
        strength_bar(info.score),
        info.entropy_bits.round() as u64
    )
}

fn print_strength(theme: &Theme, password: &str) {
    println!(
        "  {} {}",
        theme.dim("Strength:"),
        strength_badge(theme, password)
    );
}

fn copy_secret(secret: &str) -> std::result::Result<bool, String> {
    let ttl = clipboard::clipboard_ttl_secs();
    clipboard::copy_secret(secret, ttl).map_err(|err| err.to_string())
}

fn truncate_chars(text: &str, width: usize) -> String {
    let count = text.chars().count();
    if count <= width {
        return text.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let mut out: String = text.chars().take(width - 1).collect();
    out.push('…');
    out
}

fn format_local_time(time: std::time::SystemTime) -> String {
    storage::fmt_system_time(time)
}

fn dispatch_cli(command: Commands) -> Result<i32> {
    match command {
        Commands::Init(args) => cmd_init(args),
        Commands::Unlock(args) => cmd_unlock(args),
        Commands::Lock => cmd_lock(),
        Commands::Status(args) => cmd_status(args),
        Commands::SessionTtl => cmd_session_ttl(),
        Commands::ShellInit(args) => cmd_shell_init(args),
        Commands::Doctor => cmd_doctor(),
        Commands::Add(args) => cmd_add(args),
        Commands::Get(args) => cmd_get(args),
        Commands::List(args) => cmd_list(args),
        Commands::Edit(args) => cmd_edit(args),
        Commands::Rm(args) => cmd_rm(args),
        Commands::Gen(args) => cmd_gen(args),
        Commands::Audit(args) => cmd_audit(args),
        Commands::Backup(args) => cmd_backup(args),
        Commands::Rekey => cmd_rekey(),
        Commands::Browser(args) => cmd_browser(args),
        Commands::NativeHost(args) => Ok(native_host::run_native_host(&args.args)),
    }
}

/// Parse and execute a CLI invocation. Returns the process exit code.
pub fn run(args: Vec<String>) -> i32 {
    ui::init_terminal();
    if args.is_empty() {
        print_banner(&DataPaths::from_env());
        return 0;
    }

    // Browser native-messaging invocations and the explicit `native-host`
    // subcommand bypass clap because browsers pass positional origin flags.
    if args[0] == "native-host" {
        return native_host::run_native_host(&args[1..]);
    }
    if native_host::looks_like_browser_invocation(&args) {
        return native_host::run_native_host(&args);
    }
    if args[0] == clipboard::CLIPBOARD_CLEAR_COMMAND {
        return run_clipboard_clear_command(&args[1..]);
    }
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        print_banner(&DataPaths::from_env());
        let mut command = Cli::command();
        let _ = command.print_help();
        println!();
        return 0;
    }
    if args.len() == 1 && (args[0] == "--version" || args[0] == "-V") {
        println!("wjd password v{VERSION}");
        return 0;
    }

    let mut full_args = Vec::with_capacity(args.len() + 1);
    full_args.push("wjd".to_string());
    full_args.extend(args);

    let cli = match Cli::try_parse_from(full_args) {
        Ok(cli) => cli,
        Err(err) => {
            use clap::error::ErrorKind;
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                let _ = err.print();
                return 0;
            }
            let _ = err.print();
            return 2;
        }
    };

    let Some(command) = cli.command else {
        print_banner(&DataPaths::from_env());
        return 0;
    };
    match dispatch_cli(command) {
        Ok(code) => code,
        Err(err) => {
            let theme = Theme::stderr();
            ui::print_error(&theme, &err.to_string());
            1
        }
    }
}

fn run_clipboard_clear_command(args: &[String]) -> i32 {
    let mut delay = 0u64;
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if let Some(value) = arg.strip_prefix("--delay=") {
            let Ok(parsed) = value.parse::<u64>() else {
                return 1;
            };
            delay = parsed;
        } else if arg == "--delay" {
            index += 1;
            let Some(value) = args.get(index) else {
                return 1;
            };
            let Ok(parsed) = value.parse::<u64>() else {
                return 1;
            };
            delay = parsed;
        } else {
            // The digest is read from stdin only and is never accepted in
            // process arguments (which are visible in `ps` and shell history).
            return 1;
        }
        index += 1;
    }
    match clipboard::run_clipboard_clear_with_digest(delay, None) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn cmd_init(args: InitArgs) -> Result<i32> {
    let paths = DataPaths::from_env();
    if fs::symlink_metadata(&paths.vault_path).is_ok() {
        return Err(Error::msg(format!(
            "Vault already exists at {}. Refusing to overwrite it.",
            paths.vault_path.display()
        )));
    }
    let master = ask_new_master("Master Password: ")?;
    let mut vault = Vault::new();
    storage::save_new_vault_with_password(&paths, &mut vault, &master, KdfParams::default(), true)?;
    let theme = Theme::stdout();
    ui::print_ok(
        &theme,
        &format!(
            "Vault initialized at {}",
            theme.dim(&paths.vault_path.display().to_string())
        ),
    );
    println!(
        "  {} run 'wjd backup' after adding your accounts.",
        theme.dim("Tip:")
    );
    println!(
        "  {} Argon2id (m={} KiB, t={}, p={}) + HKDF-SHA256 + AES-256-GCM",
        theme.dim("Crypto:"),
        KdfParams::default().memory_kib,
        KdfParams::default().time_cost,
        KdfParams::default().parallelism
    );
    match guide::show_once(&paths.data_dir, args.no_open) {
        guide::GuideAction::Opened(path) => {
            println!(
                "  {} opened the offline quick-start guide ({})",
                theme.dim("Guide :"),
                path.display()
            );
        }
        guide::GuideAction::Printed(path) => {
            println!(
                "  {} open this offline guide in your browser: {}",
                theme.dim("Guide :"),
                path.display()
            );
        }
        guide::GuideAction::Suppressed => {
            println!(
                "  {} skipped (--no-open / WJD_NO_GUIDE); guide is at {}",
                theme.dim("Guide :"),
                guide::guide_file_path(&paths.data_dir).display()
            );
        }
        guide::GuideAction::AlreadyShown | guide::GuideAction::Unavailable => {}
    }
    Ok(0)
}

fn cmd_unlock(args: UnlockArgs) -> Result<i32> {
    if args.ttl == 0 {
        return Err(Error::msg("Session TTL must be at least 1 minute."));
    }
    if args.ttl > 1440 {
        return Err(Error::msg("Session TTL must be at most 1440 minutes."));
    }
    let paths = DataPaths::from_env();
    if !storage::vault_exists(&paths) {
        return Err(Error::msg("Vault not found. Run: wjd init"));
    }
    let theme = Theme::stdout();
    let attempts = if is_tty() { TTY_UNLOCK_ATTEMPTS } else { 1 };
    for attempt in 0..attempts {
        let master = prompt_secret("Master Password: ")?;
        match storage::load_vault_with_password(&paths, &master) {
            Ok(loaded) => {
                let ttl_seconds = args.ttl.saturating_mul(60);
                let expires_at = storage::create_session(&paths, &loaded.keys, ttl_seconds)?;
                let remaining = expires_at.saturating_sub(storage::now_unix());
                let minutes = remaining / 60;
                let seconds = remaining % 60;
                let expiry = storage::fmt_unix_hms(expires_at);
                ui::print_ok(
                    &theme,
                    &format!(
                        "Vault unlocked for {minutes}m {seconds:02}s {}",
                        theme.dim(&format!("(until {expiry})"))
                    ),
                );
                if loaded.migrated_legacy {
                    ui::print_warn(&theme, "Legacy vault format upgraded to WJD2 on unlock.");
                }
                println!(
                    "  {} {} entries available to CLI and browser bridge.",
                    theme.dim("Session:"),
                    loaded.vault.entries.len()
                );
                return Ok(0);
            }
            Err(Error::Crypto(CryptoError::AuthenticationFailed)) => {
                if attempt + 1 < attempts {
                    ui::print_error(
                        &Theme::stderr(),
                        "Invalid master password or vault was tampered with.",
                    );
                    std::thread::sleep(UNLOCK_RETRY_DELAY);
                    continue;
                }
                return Err(Error::msg(
                    "Invalid master password or vault was tampered with.",
                ));
            }
            Err(err) => return Err(err),
        }
    }
    Err(Error::msg("Authentication failed."))
}

fn cmd_lock() -> Result<i32> {
    let paths = DataPaths::from_env();
    storage::clear_session(&paths)?;
    ui::print_ok(&Theme::stdout(), "Vault locked and session cleared.");
    Ok(0)
}

fn cmd_status(args: StatusArgs) -> Result<i32> {
    let paths = DataPaths::from_env();
    let initialized = storage::vault_exists(&paths);
    let status = vault_status(&paths);
    if args.compact {
        // Deliberately path-free, secret-free, and ANSI-free for shell prompts
        // and scripts. Only the remaining TTL is exposed when unlocked.
        let line = match &status {
            VaultStatus::Unlocked { remaining_secs } => format!("unlocked {remaining_secs}"),
            VaultStatus::Locked => "locked".to_string(),
            VaultStatus::NotInitialized => "not_initialized".to_string(),
        };
        let _ = writeln!(io::stdout().lock(), "{line}");
        return Ok(0);
    }
    let remaining = match &status {
        VaultStatus::Unlocked { remaining_secs } => *remaining_secs,
        _ => 0,
    };
    let inspect = if initialized {
        storage::inspect_vault(&paths).ok()
    } else {
        None
    };
    let metadata = if initialized {
        fs::metadata(&paths.vault_path).ok()
    } else {
        None
    };
    let entries = if matches!(status, VaultStatus::Unlocked { .. }) {
        storage::get_active_session(&paths)
            .ok()
            .flatten()
            .and_then(|session| {
                let blob = storage::read_vault_blob(&paths).ok()?;
                let opened = crypto::open_with_keys(&blob, &session.keys).ok()?;
                let vault = storage::parse_vault_plaintext(&opened.plaintext).ok()?;
                Some(vault.entries.len())
            })
    } else {
        None
    };

    if args.json {
        let payload = json!({
            "vault_path": paths.vault_path.display().to_string(),
            "initialized": initialized,
            "status": status.label(),
            "unlocked": matches!(status, VaultStatus::Unlocked { .. }),
            "locked": matches!(status, VaultStatus::Locked),
            "remaining_seconds": remaining,
            "entries": entries,
            "format": inspect.as_ref().map(|info| info.format.label()),
            "kdf": inspect.as_ref().map(|info| json!({
                "memory_kib": info.params.memory_kib,
                "time_cost": info.params.time_cost,
                "parallelism": info.params.parallelism
            })),
            "size_bytes": metadata.as_ref().map(|meta| meta.len()),
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(0);
    }

    let theme = Theme::stdout();
    println!("{} {}", theme.bold("Vault:"), paths.vault_path.display());
    println!("  {} {}", theme.dim("Status   :"), status.colorize(&theme));
    if !initialized {
        println!("  {}", theme.yellow("Vault not initialized. Run: wjd init"));
        return Ok(0);
    }
    if let Some(meta) = &metadata {
        println!("  {} {} bytes", theme.dim("Size     :"), meta.len());
        if let Ok(modified) = meta.modified() {
            println!(
                "  {} {}",
                theme.dim("Modified :"),
                format_local_time(modified)
            );
        }
    }
    if let Some(info) = &inspect {
        let kdf = format!(
            "Argon2id (m={} KiB, t={}, p={}) + HKDF-SHA256 + AES-256-GCM",
            info.params.memory_kib, info.params.time_cost, info.params.parallelism
        );
        println!(
            "  {} {} · {kdf}",
            theme.dim("Format   :"),
            info.format.label()
        );
    } else {
        println!(
            "  {} {}",
            theme.dim("Format   :"),
            theme.red("unreadable or invalid vault header")
        );
    }
    if let Some(count) = entries {
        println!("  {} {}", theme.dim("Entries  :"), count);
    }
    if remaining > 0 {
        let minutes = remaining / 60;
        let seconds = remaining % 60;
        println!(
            "  {} {}m {seconds:02}s remaining",
            theme.dim("Session  :"),
            minutes
        );
    } else {
        println!("  {} locked", theme.dim("Session  :"));
    }
    Ok(0)
}

fn cmd_session_ttl() -> Result<i32> {
    // Fast, non-secret prompt helper: reads only the session file, never the
    // vault, never prompts, never writes to stderr, and prints nothing unless
    // a valid unexpired session is active.
    let paths = DataPaths::from_env();
    if storage::vault_exists(&paths) {
        if let Ok(Some(session)) = storage::get_active_session(&paths) {
            let remaining = session.remaining_seconds();
            if remaining > 0 {
                let _ = writeln!(io::stdout().lock(), "{remaining}");
            }
        }
    }
    Ok(0)
}

fn cmd_shell_init(args: ShellInitArgs) -> Result<i32> {
    match args.shell {
        ShellKind::Bash => {
            let mut out = io::stdout().lock();
            out.write_all(include_str!("../shell/wjd-prompt.bash").as_bytes())?;
            out.flush()?;
        }
    }
    Ok(0)
}

fn cmd_doctor() -> Result<i32> {
    let paths = DataPaths::from_env();
    let theme = Theme::stdout();
    let mut issues = 0u32;
    let mut warnings = 0u32;
    println!("{}", theme.bold("wjd password doctor"));
    println!();

    let report_ok = |message: String| {
        println!("  {} {message}", theme.green("✓"));
    };
    let mut report_warn = |message: String| {
        warnings += 1;
        println!("  {} {message}", theme.yellow("!"));
    };
    let mut report_issue = |message: String| {
        issues += 1;
        println!("  {} {message}", theme.red("✗"));
    };

    // Data directory permissions.
    if paths.data_dir.exists() || fs::symlink_metadata(&paths.data_dir).is_ok() {
        let is_symlink = fs::symlink_metadata(&paths.data_dir)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false);
        if is_symlink {
            report_issue(format!(
                "Data directory {} is a symbolic link; refusing to trust it.",
                paths.data_dir.display()
            ));
        } else if let Some(mode) = platform::mode_bits(&paths.data_dir) {
            if mode & 0o077 != 0 {
                report_issue(format!(
                    "Data directory {} is too open (mode {:04o}); expected 0700.",
                    paths.data_dir.display(),
                    mode
                ));
            } else {
                report_ok(format!(
                    "Data directory {} has private permissions ({:04o}).",
                    paths.data_dir.display(),
                    mode
                ));
            }
        } else {
            let summary = platform::permission_summary(&paths.data_dir, true);
            if summary.contains('!') || summary == "ACL unchecked" {
                report_issue(format!(
                    "Data directory {} permissions need review: {summary}.",
                    paths.data_dir.display()
                ));
            } else {
                report_ok(format!(
                    "Data directory {} permissions: {summary}.",
                    paths.data_dir.display()
                ));
            }
        }
    } else {
        println!(
            "  {} Data directory not created yet: {}",
            theme.dim("•"),
            paths.data_dir.display()
        );
    }

    // Vault integrity and permissions.
    let mut header = None;
    if fs::symlink_metadata(&paths.vault_path).is_ok() {
        let vault_symlink = fs::symlink_metadata(&paths.vault_path)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false);
        if vault_symlink {
            report_issue(format!(
                "Vault path {} is a symbolic link; refusing to follow it.",
                paths.vault_path.display()
            ));
        } else if let Some(mode) = platform::mode_bits(&paths.vault_path) {
            if mode & 0o077 != 0 {
                report_issue(format!(
                    "Vault file {} is too open (mode {:04o}); expected 0600.",
                    paths.vault_path.display(),
                    mode
                ));
            } else {
                report_ok(format!(
                    "Vault file {} has private permissions ({:04o}).",
                    paths.vault_path.display(),
                    mode
                ));
            }
        } else {
            let summary = platform::permission_summary(&paths.vault_path, false);
            if summary.contains('!') || summary == "ACL unchecked" {
                report_issue(format!(
                    "Vault file {} permissions need review: {summary}.",
                    paths.vault_path.display()
                ));
            } else {
                report_ok(format!(
                    "Vault file {} permissions: {summary}.",
                    paths.vault_path.display()
                ));
            }
        }
        if vault_symlink {
            report_issue(
                "Vault header could not be inspected because the path is a symlink.".to_string(),
            );
        } else {
            match storage::inspect_vault(&paths) {
                Ok(info) => {
                    header = Some(info);
                    if info.format == crypto::VaultFormat::LegacyV1 {
                        report_warn(
                            "Vault uses legacy WJD1 format; the next unlock upgrades it to WJD2."
                                .to_string(),
                        );
                    } else {
                        report_ok("Vault header is valid (WJD2).".to_string());
                    }
                    if info.params.memory_kib >= 65_536
                        && info.params.time_cost >= 2
                        && info.params.parallelism >= 1
                    {
                        report_ok(format!(
                            "KDF parameters: Argon2id m={} KiB, t={}, p={}.",
                            info.params.memory_kib, info.params.time_cost, info.params.parallelism
                        ));
                    } else {
                        report_issue(format!(
                            "KDF parameters are below recommended strength (m={} KiB, t={}, p={}). Use 'wjd rekey' to upgrade.",
                            info.params.memory_kib,
                            info.params.time_cost,
                            info.params.parallelism
                        ));
                    }
                }
                Err(err) => {
                    report_issue(format!("Vault header is invalid: {err}"));
                }
            }
        }
    } else {
        println!("  {} Vault not initialized. Run: wjd init", theme.dim("•"));
    }

    // Session hygiene.
    if fs::symlink_metadata(&paths.session_path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
    {
        report_issue("Session file is a symbolic link; refusing to use it.".to_string());
    }
    match storage::get_active_session(&paths) {
        Ok(Some(session)) => {
            if let Some(mode) = platform::mode_bits(&paths.session_path) {
                if mode & 0o077 != 0 {
                    report_issue(format!(
                        "Session file is too open (mode {:04o}); expected 0600.",
                        mode
                    ));
                } else {
                    report_ok(format!(
                        "Session file has private permissions ({:04o}).",
                        mode
                    ));
                }
            }
            let remaining = session.remaining_seconds();
            let decrypts = header.is_some()
                && storage::read_vault_blob(&paths)
                    .ok()
                    .and_then(|blob| crypto::open_with_keys(&blob, &session.keys).ok())
                    .is_some();
            if decrypts {
                report_ok(format!(
                    "Active session unlocks the vault ({}m {:02}s remaining).",
                    remaining / 60,
                    remaining % 60
                ));
            } else {
                report_issue(
                    "Active session cannot decrypt the vault. Run: wjd lock && wjd unlock"
                        .to_string(),
                );
            }
        }
        Ok(None) => report_ok("Session is locked (no cached keys).".to_string()),
        Err(err) => report_issue(format!("Session file is unreadable: {err}")),
    }

    // Clipboard backend (warn only; headless hosts are normal).
    let clipboard_backend = clipboard::backend_label();
    if clipboard_backend != "unavailable" {
        report_ok(format!(
            "Clipboard backend '{clipboard_backend}' is available; digest-verified auto-clear is scheduled per copy."
        ));
    } else {
        report_warn(
            "Clipboard backend is unavailable in this environment; use 'wjd get <name> --show'."
                .to_string(),
        );
    }

    // Browser bridge manifests.
    let home = platform::home_dir();
    match browser::status_native_host(&paths, &home, browser::current_platform()) {
        Ok(status) => {
            let installed = status
                .browsers
                .iter()
                .filter(|browser| browser.installed)
                .count();
            if installed == 0 {
                println!(
                    "  {} Browser bridge manifests not installed (run: wjd browser install).",
                    theme.dim("•")
                );
            } else {
                report_ok(format!(
                    "Browser bridge manifests installed for {installed} browser(s)."
                ));
            }
            for directory in [
                &status.extension_dirs.chrome,
                &status.extension_dirs.firefox,
            ] {
                if !directory.is_dir() {
                    report_warn(format!(
                        "Extension build missing: {} (run: wjd browser install).",
                        directory.display()
                    ));
                }
            }
        }
        Err(err) => report_warn(format!("Could not inspect browser bridge: {err}")),
    }

    // Embedded passphrase wordlist.
    let words = platform::WORDLIST_RAW
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count();
    if words == 2048 {
        report_ok("Passphrase wordlist: 2048 words (11 bits per word).".to_string());
    } else {
        report_issue(format!(
            "Passphrase wordlist has {words} words; expected 2048."
        ));
    }

    println!();
    if issues == 0 {
        if warnings == 0 {
            ui::print_ok(&theme, "All checks passed.");
        } else {
            ui::print_ok(
                &theme,
                &format!("All critical checks passed ({warnings} warning(s))."),
            );
        }
        Ok(0)
    } else {
        println!("{} {issues} issue(s) found.", theme.red("✗"));
        Ok(1)
    }
}

fn cmd_add(args: AddArgs) -> Result<i32> {
    let paths = DataPaths::from_env();
    let name = validate_entry_name(&args.name)?;
    let mut unlocked = unlock_vault(&paths)?;
    let theme = Theme::stdout();
    let exists = unlocked.vault.entries.contains_key(&name);
    if exists && !args.force {
        if is_tty() {
            if !confirm(&format!("Entry '{name}' exists. Update it?"), false)? {
                println!("{}", theme.dim("Cancelled."));
                return Ok(1);
            }
        } else {
            return Err(Error::msg(format!(
                "Entry '{name}' exists. Use --force to update it."
            )));
        }
    }

    let (existing_username, existing_url, existing_notes, existing_tags) =
        match unlocked.vault.entries.get(&name) {
            Some(entry) => (
                entry.username.clone(),
                entry.url.clone(),
                entry.notes.clone(),
                entry.tags.clone(),
            ),
            None => (String::new(), String::new(), String::new(), Vec::new()),
        };

    let username = match &args.username {
        Some(value) => value.clone(),
        None if exists => existing_username,
        None if is_tty() => prompt_line("Username: ")?,
        None => String::new(),
    };
    let url = match &args.url {
        Some(value) => value.clone(),
        None if exists => existing_url,
        None => String::new(),
    };
    let notes = match &args.notes {
        Some(value) => value.clone(),
        None if exists => existing_notes,
        None => String::new(),
    };
    let tags = if has_tag_args(&args.tag, &args.tags, false) {
        collect_tags(&args.tag, &args.tags)
    } else if exists {
        existing_tags
    } else {
        Vec::new()
    };
    validate_single_line("Username", &username, MAX_USERNAME_CHARS)?;
    validate_single_line("URL", &url, MAX_URL_CHARS)?;
    validate_notes(&notes)?;
    validate_tags(&tags)?;

    let (password, password_changed) = if args.keep_password && exists {
        let existing_password = unlocked
            .vault
            .entries
            .get(&name)
            .map(|entry| entry.password.clone())
            .unwrap_or_default();
        (Zeroizing::new(existing_password), false)
    } else if args.manual {
        (ask_manual_password()?, true)
    } else {
        // Generation is the default for `wjd add`, matching `--gen`; the
        // password is never read from command-line arguments.
        (
            Zeroizing::new(generate_from_options(&args.generator)?),
            true,
        )
    };

    let now = storage::now_iso();
    let action = if let Some(entry) = unlocked.vault.entries.get_mut(&name) {
        if password_changed && !entry.password.is_empty() && *password != entry.password {
            let old_password = std::mem::take(&mut entry.password);
            entry.push_history(old_password, &now);
            entry.password = (*password).clone();
            entry.password_updated_at = now.clone();
        } else if password_changed {
            entry.password = (*password).clone();
            entry.password_updated_at = now.clone();
        }
        entry.username = username.clone();
        entry.url = url;
        entry.notes = notes;
        entry.tags = tags;
        entry.updated_at = now.clone();
        entry.normalize(&now);
        "Updated"
    } else {
        let mut entry = Entry {
            username: username.clone(),
            password: (*password).clone(),
            url,
            notes,
            tags,
            created_at: now.clone(),
            updated_at: now.clone(),
            password_updated_at: now.clone(),
            history: Vec::new(),
        };
        entry.normalize(&now);
        unlocked.vault.entries.insert(name.clone(), entry);
        "Saved"
    };
    unlocked.save(&paths)?;

    let who = if username.is_empty() {
        String::new()
    } else {
        format!(" {}", theme.dim(&format!("({username})")))
    };
    ui::print_ok(&theme, &format!("{action} {}{who}", theme.bold(&name)));
    if password_changed {
        print_strength(&theme, &password);
        if args.no_copy {
            println!("  {} {}", theme.dim("Password:"), theme.bold(&password));
        } else {
            match copy_secret(&password) {
                Ok(scheduled) => {
                    let ttl = clipboard::clipboard_ttl_secs();
                    let extra = if scheduled {
                        format!(" {}", theme.dim(&format!("(clears in {ttl}s)")))
                    } else {
                        String::new()
                    };
                    ui::print_ok(&theme, &format!("Copied password to clipboard{extra}"));
                }
                Err(_) => {
                    ui::print_warn(&theme, "Clipboard unavailable; here is the password:");
                    println!("  {}", theme.bold(&password));
                }
            }
        }
    }
    Ok(0)
}

fn cmd_get(args: GetArgs) -> Result<i32> {
    let paths = DataPaths::from_env();
    let name = validate_entry_name(&args.name)?;
    let unlocked = unlock_vault(&paths)?;
    let Some(entry) = unlocked.vault.entries.get(&name) else {
        return Err(missing_entry_error(&name, &unlocked.vault.entries));
    };

    if let Some(field) = &args.field {
        let value: Zeroizing<String> = match field.as_str() {
            "username" => Zeroizing::new(entry.username.clone()),
            "password" => Zeroizing::new(entry.password.clone()),
            "url" => Zeroizing::new(entry.url.clone()),
            "notes" => Zeroizing::new(entry.notes.clone()),
            "tags" => Zeroizing::new(entry.tags.join(",")),
            _ => Zeroizing::new(String::new()),
        };
        println!("{}", value.as_str());
        return Ok(0);
    }

    let theme = Theme::stdout();
    println!("{}", theme.bold(&name));
    println!(
        "  {} {}",
        theme.dim("Username :"),
        if entry.username.is_empty() {
            "—"
        } else {
            &entry.username
        }
    );
    if !entry.url.is_empty() {
        println!("  {} {}", theme.dim("URL      :"), entry.url);
    }
    if !entry.tags.is_empty() {
        println!("  {} {}", theme.dim("Tags     :"), entry.tags.join(", "));
    }
    if !entry.notes.is_empty() {
        println!("  {} {}", theme.dim("Notes    :"), entry.notes);
    }
    println!(
        "  {} {}",
        theme.dim("Updated  :"),
        storage::fmt_time(&entry.updated_at)
    );
    println!(
        "  {} {}",
        theme.dim("Strength :"),
        strength_badge(&theme, &entry.password)
    );

    if args.show {
        println!(
            "  {} {}",
            theme.dim("Password :"),
            theme.bold(&entry.password)
        );
        if args.copy {
            match copy_secret(&entry.password) {
                Ok(scheduled) => {
                    let ttl = clipboard::clipboard_ttl_secs();
                    let extra = if scheduled {
                        format!(" {}", theme.dim(&format!("(clears in {ttl}s)")))
                    } else {
                        String::new()
                    };
                    ui::print_ok(&theme, &format!("Copied password to clipboard{extra}"));
                }
                Err(_) => {
                    ui::print_warn(&theme, "Clipboard unavailable; password shown above.");
                }
            }
        }
        return Ok(0);
    }

    match copy_secret(&entry.password) {
        Ok(scheduled) => {
            let ttl = clipboard::clipboard_ttl_secs();
            let extra = if scheduled {
                format!(" {}", theme.dim(&format!("(clears in {ttl}s)")))
            } else {
                String::new()
            };
            ui::print_ok(&theme, &format!("Copied password to clipboard{extra}"));
            Ok(0)
        }
        Err(_) => Err(Error::msg(
            "Clipboard unavailable. Use --show to print the password.",
        )),
    }
}

fn cmd_list(args: ListArgs) -> Result<i32> {
    let paths = DataPaths::from_env();
    let unlocked = unlock_vault(&paths)?;
    let entries = &unlocked.vault.entries;
    let query = args
        .query
        .as_ref()
        .map(|value| value.trim().to_lowercase())
        .filter(|value| !value.is_empty());

    let mut matched: Vec<&String> = entries
        .keys()
        .filter(|name| {
            let entry = &entries[*name];
            if let Some(tag) = &args.tag {
                if !entry.tags.iter().any(|item| item == tag) {
                    return false;
                }
            }
            match &query {
                None => true,
                Some(needle) => {
                    let haystack = format!(
                        "{name}\n{}\n{}\n{}\n{}",
                        entry.username,
                        entry.url,
                        entry.notes,
                        entry.tags.join(" ")
                    )
                    .to_lowercase();
                    haystack.contains(needle)
                }
            }
        })
        .collect();

    matched.sort_by(|left, right| {
        let left_entry = &entries[*left];
        let right_entry = &entries[*right];
        let ordering = match args.sort {
            SortKey::Name => left
                .to_lowercase()
                .cmp(&right.to_lowercase())
                .then_with(|| left.cmp(right)),
            SortKey::Updated => left_entry.updated_at.cmp(&right_entry.updated_at),
            SortKey::Created => left_entry.created_at.cmp(&right_entry.created_at),
            SortKey::Strength => password_strength(&left_entry.password)
                .score
                .cmp(&password_strength(&right_entry.password).score),
        };
        if args.reverse {
            ordering.reverse()
        } else {
            ordering
        }
    });

    let theme = Theme::stdout();
    if args.json {
        let items: Vec<Value> = matched
            .iter()
            .map(|name| {
                let entry = &entries[*name];
                let info = password_strength(&entry.password);
                json!({
                    "name": name,
                    "username": entry.username,
                    "url": entry.url,
                    "notes": entry.notes,
                    "tags": entry.tags,
                    "created_at": entry.created_at,
                    "updated_at": entry.updated_at,
                    "password_updated_at": entry.password_updated_at,
                    "strength": {
                        "score": info.score,
                        "label": info.label,
                        "entropy_bits": info.entropy_bits,
                    }
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&items)?);
        return Ok(0);
    }

    if matched.is_empty() {
        if let Some(needle) = &args.query {
            if !needle.trim().is_empty() {
                println!(
                    "{}",
                    theme.dim(&format!("No matches for '{}'.", needle.trim()))
                );
                return Ok(0);
            }
        }
        if let Some(tag) = &args.tag {
            println!("{}", theme.dim(&format!("No entries tagged '{tag}'.")));
        } else {
            println!("{}", theme.dim("No entries saved."));
        }
        return Ok(0);
    }

    let title = if let Some(tag) = &args.tag {
        format!("Accounts tagged '{tag}'")
    } else if let Some(query) = &args.query {
        format!("Search results for '{}'", query.trim())
    } else {
        "Saved accounts".to_string()
    };
    println!("{} ({})", theme.bold(&title), matched.len());
    let mut headers: Vec<&str> = vec!["NAME", "USERNAME", "STRENGTH", "TAGS", "UPDATED"];
    if args.verbose {
        headers.extend(["URL", "CREATED", "PW AGE"]);
    }
    let rows: Vec<Vec<String>> = matched
        .iter()
        .map(|name| {
            let entry = &entries[*name];
            let info = password_strength(&entry.password);
            let tags_text = if entry.tags.is_empty() {
                "—".to_string()
            } else {
                entry.tags.join(", ")
            };
            let mut row = vec![
                truncate_chars(name, 28),
                truncate_chars(
                    if entry.username.is_empty() {
                        "—"
                    } else {
                        &entry.username
                    },
                    24,
                ),
                info.label.to_string(),
                truncate_chars(&tags_text, 28),
                storage::fmt_time(&entry.updated_at),
            ];
            if args.verbose {
                let age = storage::days_since(if entry.password_updated_at.is_empty() {
                    &entry.updated_at
                } else {
                    &entry.password_updated_at
                })
                .map(|days| format!("{days}d"))
                .unwrap_or_else(|| "—".to_string());
                row.push(truncate_chars(
                    if entry.url.is_empty() {
                        "—"
                    } else {
                        &entry.url
                    },
                    36,
                ));
                row.push(storage::fmt_time(&entry.created_at));
                row.push(age);
            }
            row
        })
        .collect();
    ui::print_table(&theme, &headers, &rows);
    Ok(0)
}

fn cmd_edit(args: EditArgs) -> Result<i32> {
    let paths = DataPaths::from_env();
    let name = validate_entry_name(&args.name)?;
    let mut unlocked = unlock_vault(&paths)?;
    let theme = Theme::stdout();
    if !unlocked.vault.entries.contains_key(&name) {
        return Err(missing_entry_error(&name, &unlocked.vault.entries));
    }

    let mut changed = false;
    let mut metadata_updates: Vec<EntryUpdate> = Vec::new();
    if let Some(username) = args.username.clone() {
        validate_single_line("Username", &username, MAX_USERNAME_CHARS)?;
        metadata_updates.push(Box::new(move |entry| entry.username = username));
        changed = true;
    }
    if let Some(url) = args.url.clone() {
        validate_single_line("URL", &url, MAX_URL_CHARS)?;
        metadata_updates.push(Box::new(move |entry| entry.url = url));
        changed = true;
    }
    if let Some(notes) = args.notes.clone() {
        validate_notes(&notes)?;
        metadata_updates.push(Box::new(move |entry| entry.notes = notes));
        changed = true;
    }
    if args.clear_tags {
        metadata_updates.push(Box::new(|entry| entry.tags.clear()));
        changed = true;
    } else if has_tag_args(&args.tag, &args.tags, false) {
        let tags = collect_tags(&args.tag, &args.tags);
        validate_tags(&tags)?;
        metadata_updates.push(Box::new(move |entry| entry.tags = tags));
        changed = true;
    }

    let want_password =
        args.generate || args.manual || args.generator.passphrase || args.generator.words.is_some();
    let mut new_password: Option<Zeroizing<String>> = None;
    if want_password {
        let password = if args.manual {
            ask_manual_password()?
        } else {
            Zeroizing::new(generate_from_options(&args.generator)?)
        };
        let existing_password = unlocked
            .vault
            .entries
            .get(&name)
            .map(|entry| entry.password.as_str())
            .unwrap_or("");
        if password.as_str() != existing_password {
            new_password = Some(password);
            changed = true;
        }
    }

    if !changed {
        return Err(Error::msg(
            "Nothing to update. Use -u/--username, --url, --notes, --tag, --clear-tags, --generate, or --manual.",
        ));
    }

    let now = storage::now_iso();
    let password_changed = new_password.is_some();
    {
        let Some(entry) = unlocked.vault.entries.get_mut(&name) else {
            return Err(Error::msg(
                "Entry disappeared before the update could be saved.",
            ));
        };
        for update in metadata_updates {
            update(entry);
        }
        if let Some(password) = &new_password {
            let old_password = std::mem::take(&mut entry.password);
            entry.push_history(old_password, &now);
            entry.password = (**password).clone();
            entry.password_updated_at = now.clone();
        }
        entry.updated_at = now.clone();
        entry.normalize(&now);
    }
    unlocked.save(&paths)?;
    ui::print_ok(&theme, &format!("Updated {}", theme.bold(&name)));

    if let Some(password) = new_password.as_ref() {
        print_strength(&theme, password);
        if args.no_copy {
            println!("  {} {}", theme.dim("Password:"), theme.bold(password));
        } else {
            match copy_secret(password) {
                Ok(scheduled) => {
                    let ttl = clipboard::clipboard_ttl_secs();
                    let extra = if scheduled {
                        format!(" {}", theme.dim(&format!("(clears in {ttl}s)")))
                    } else {
                        String::new()
                    };
                    ui::print_ok(&theme, &format!("Copied password to clipboard{extra}"));
                }
                Err(_) => {
                    ui::print_warn(&theme, "Clipboard unavailable; here is the new password:");
                    println!("  {}", theme.bold(password));
                }
            }
        }
    } else if password_changed {
        // Defensive: password_changed implies new_password is Some above.
        return Err(Error::msg("Password update state was inconsistent."));
    }
    Ok(0)
}

fn cmd_rm(args: RmArgs) -> Result<i32> {
    let paths = DataPaths::from_env();
    let name = validate_entry_name(&args.name)?;
    let mut unlocked = unlock_vault(&paths)?;
    let theme = Theme::stdout();
    if !unlocked.vault.entries.contains_key(&name) {
        return Err(missing_entry_error(&name, &unlocked.vault.entries));
    }
    if !args.yes && !confirm(&format!("Delete '{name}'?"), false)? {
        println!("{}", theme.dim("Cancelled."));
        return Ok(1);
    }
    unlocked.vault.entries.remove(&name);
    unlocked.save(&paths)?;
    ui::print_ok(&theme, &format!("Removed {}", theme.bold(&name)));
    Ok(0)
}

fn cmd_gen(args: GenArgs) -> Result<i32> {
    if args.count < 1 || args.count > 100 {
        return Err(Error::msg("--count must be between 1 and 100."));
    }
    let mut options = args.generator.clone();
    if let Some(length) = args.length_pos {
        options.length = length;
    }
    let theme = Theme::stdout();
    if args.count == 1 {
        let generated = Zeroizing::new(generate_from_options(&options)?);
        println!("{}", theme.bold(&generated));
        print_strength(&theme, &generated);
        if !args.no_copy {
            match copy_secret(&generated) {
                Ok(scheduled) => {
                    let ttl = clipboard::clipboard_ttl_secs();
                    let extra = if scheduled {
                        format!(" {}", theme.dim(&format!("(clears in {ttl}s)")))
                    } else {
                        String::new()
                    };
                    ui::print_ok(&theme, &format!("Copied to clipboard{extra}"));
                }
                Err(_) => {
                    if io::stderr().is_terminal() {
                        ui::print_warn(
                            &Theme::stderr(),
                            "Clipboard unavailable; password not copied.",
                        );
                    }
                }
            }
        }
        return Ok(0);
    }

    for index in 1..=args.count {
        let generated = Zeroizing::new(generate_from_options(&options)?);
        println!("{index:>3}. {}", theme.bold(&generated));
    }
    println!(
        "{}",
        theme.dim(&format!("Generated {} passwords (not copied).", args.count))
    );
    Ok(0)
}

fn cmd_audit(args: AuditArgs) -> Result<i32> {
    if args.days < 1 {
        return Err(Error::msg("--days must be at least 1."));
    }
    let paths = DataPaths::from_env();
    let unlocked = unlock_vault(&paths)?;
    let entries = &unlocked.vault.entries;
    let theme = Theme::stdout();

    if entries.is_empty() {
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "entries": 0,
                    "weak": [],
                    "reused": [],
                    "stale": [],
                    "threshold_days": args.days,
                }))?
            );
        } else {
            println!(
                "{}",
                theme.dim("Vault is empty. Add entries with: wjd add <name>")
            );
        }
        return Ok(0);
    }

    let mut weak: Vec<(&String, generator::StrengthInfo)> = Vec::new();
    let mut reused_map: std::collections::BTreeMap<&str, Vec<&String>> =
        std::collections::BTreeMap::new();
    let mut stale: Vec<(&String, i64)> = Vec::new();
    for (name, entry) in entries {
        let info = password_strength(&entry.password);
        if info.score <= 1 {
            weak.push((name, info));
        }
        if !entry.password.is_empty() {
            reused_map.entry(&entry.password).or_default().push(name);
        }
        let reference = if entry.password_updated_at.is_empty() {
            &entry.updated_at
        } else {
            &entry.password_updated_at
        };
        if let Some(age) = storage::days_since(reference) {
            if age >= args.days {
                stale.push((name, age));
            }
        }
    }
    weak.sort_by(|left, right| {
        left.1
            .score
            .cmp(&right.1.score)
            .then_with(|| left.0.to_lowercase().cmp(&right.0.to_lowercase()))
    });
    let mut reused: Vec<Vec<String>> = reused_map
        .values()
        .filter(|group| group.len() > 1)
        .map(|group| {
            let mut names: Vec<String> = group.iter().map(|name| (*name).clone()).collect();
            names.sort_by_key(|name| name.to_lowercase());
            names
        })
        .collect();
    reused.sort();
    stale.sort_by(|left, right| {
        right
            .1
            .cmp(&left.1)
            .then_with(|| left.0.to_lowercase().cmp(&right.0.to_lowercase()))
    });

    if args.json {
        let weak_json: Vec<Value> = weak
            .iter()
            .map(|(name, info)| {
                json!({
                    "service": name,
                    "score": info.score,
                    "label": info.label,
                    "entropy_bits": info.entropy_bits,
                })
            })
            .collect();
        let stale_json: Vec<Value> = stale
            .iter()
            .map(|(name, days)| json!({"service": name, "days": days}))
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "entries": entries.len(),
                "weak": weak_json,
                "reused": reused,
                "stale": stale_json,
                "threshold_days": args.days,
            }))?
        );
        return Ok(0);
    }

    println!("{}", theme.bold("Password audit"));
    println!(
        "  Entries: {}   Weak: {}   Reused groups: {}   Stale (>{ }d): {}",
        entries.len(),
        if weak.is_empty() {
            theme.green(&weak.len().to_string())
        } else {
            theme.red(&weak.len().to_string())
        },
        if reused.is_empty() {
            theme.green(&reused.len().to_string())
        } else {
            theme.red(&reused.len().to_string())
        },
        args.days,
        if stale.is_empty() {
            theme.green(&stale.len().to_string())
        } else {
            theme.yellow(&stale.len().to_string())
        }
    );
    let mut issues = false;
    if !weak.is_empty() {
        issues = true;
        println!("\n{}", theme.yellow("Weak passwords:"));
        for (name, info) in &weak {
            println!(
                "  ⚠ {} — {} ({}/4)",
                theme.bold(name),
                info.label,
                info.score
            );
            if let Some(suggestion) = info.suggestions.first() {
                println!("    {} → {suggestion}", theme.dim(""));
            }
        }
    }
    if !reused.is_empty() {
        issues = true;
        println!("\n{}", theme.yellow("Reused passwords:"));
        for group in &reused {
            println!("  ⚠ Shared by: {}", group.join(", "));
        }
    }
    if !stale.is_empty() {
        issues = true;
        println!("\n{}", theme.yellow("Old passwords:"));
        for (name, age) in &stale {
            println!("  ⚠ {} — unchanged for {age} days", theme.bold(name));
        }
    }
    if issues {
        println!("\n{}", theme.dim("Rotate with: wjd edit <name> --generate"));
    } else {
        println!(
            "\n{}",
            theme.green("✓ No weak, reused, or stale passwords found.")
        );
    }
    Ok(0)
}

fn cmd_backup(args: BackupArgs) -> Result<i32> {
    let paths = DataPaths::from_env();
    if !storage::vault_exists(&paths) {
        return Err(Error::msg("Vault not found. Run: wjd init"));
    }
    let target = storage::backup_vault(&paths, args.dir.as_deref())?;
    let size = fs::metadata(&target).map(|meta| meta.len()).unwrap_or(0);
    let theme = Theme::stdout();
    ui::print_ok(
        &theme,
        &format!(
            "Encrypted backup created: {} ({size} bytes)",
            theme.dim(&target.display().to_string())
        ),
    );
    Ok(0)
}

fn cmd_rekey() -> Result<i32> {
    let paths = DataPaths::from_env();
    if !storage::vault_exists(&paths) {
        return Err(Error::msg("Vault not found. Run: wjd init"));
    }
    let current = prompt_secret("Current Master Password: ")?;
    let loaded = match storage::load_vault_with_password(&paths, &current) {
        Ok(loaded) => loaded,
        Err(Error::Crypto(CryptoError::AuthenticationFailed)) => {
            return Err(Error::msg("Invalid current master password."))
        }
        Err(err) => return Err(err),
    };
    drop(current);
    let new_master = ask_new_master("New Master Password: ")?;
    let mut vault = loaded.vault;
    let _saved = storage::rekey_vault(&paths, &mut vault, &new_master, KdfParams::default())?;
    let _ = storage::clear_session(&paths);
    let theme = Theme::stdout();
    ui::print_ok(&theme, "Master password changed. Existing session cleared.");
    println!("  {} Unlock again with: wjd unlock", theme.dim("Next:"));
    Ok(0)
}

fn cmd_browser(args: BrowserArgs) -> Result<i32> {
    let paths = DataPaths::from_env();
    let home = platform::home_dir();
    let platform_name = browser::current_platform();
    let theme = Theme::stdout();
    match args.action {
        BrowserAction::Install(select) => {
            let report = browser::install_native_host_for_browsers(
                &paths,
                select.selection(),
                home,
                platform_name,
            )?;
            ui::print_ok(&theme, "Native messaging host installed");
            println!("  {} {}", theme.dim("Host name    :"), report.name);
            println!(
                "  {} {}",
                theme.dim("Host binary  :"),
                report.executable.display()
            );
            println!(
                "  {} {} (Chrome/Chromium/Edge/Brave)",
                theme.dim("Extension ID :"),
                report.extension_id
            );
            println!(
                "  {} {} (Firefox)",
                theme.dim("Firefox ID   :"),
                report.firefox_extension_id
            );
            println!(
                "  {} {}",
                theme.dim("Chrome build :"),
                report.extension_dirs.chrome.display()
            );
            println!(
                "  {} {}",
                theme.dim("Firefox build:"),
                report.extension_dirs.firefox.display()
            );
            for (browser, manifest) in &report.manifests {
                println!("  {:<13}: {}", browser, manifest.display());
            }
            println!("\n  {}", theme.bold("Next steps"));
            println!("    Chromium (Chrome, Chromium, Edge, Brave):");
            println!(
                "      1. Open chrome://extensions (or edge://extensions / brave://extensions)"
            );
            println!("      2. Enable Developer mode and choose 'Load unpacked'");
            println!(
                "         Select: {}",
                theme.dim(&report.extension_dirs.chrome.display().to_string())
            );
            println!("    Firefox:");
            println!("      1. Open about:debugging#/runtime/this-firefox");
            println!("      2. Choose 'Load Temporary Add-on' and select manifest.json in:");
            println!(
                "         {}",
                theme.dim(&report.extension_dirs.firefox.display().to_string())
            );
            println!(
                "    Then unlock the vault in a terminal: {}",
                theme.bold("wjd unlock --ttl 5")
            );
            Ok(0)
        }
        BrowserAction::Status(select) => {
            let status = browser::status_native_host(&paths, &home, platform_name)?;
            println!("{}", theme.bold("Browser bridge"));
            println!("  {} {}", theme.dim("Host name   :"), status.name);
            println!(
                "  {} {} (Chrome/Chromium/Edge/Brave)",
                theme.dim("Extension ID:"),
                status.extension_id
            );
            println!(
                "  {} {} (Firefox)",
                theme.dim("Firefox ID  :"),
                status.firefox_extension_id
            );
            println!(
                "  {} {}",
                theme.dim("Host binary :"),
                status.executable.display()
            );
            for (label, directory) in [
                ("Chrome build", &status.extension_dirs.chrome),
                ("Firefox build", &status.extension_dirs.firefox),
            ] {
                let state = if directory.is_dir() {
                    "found"
                } else {
                    "missing"
                };
                println!("  {:<13}: {} ({state})", label, directory.display());
            }
            let selected = select.selection();
            let selected = match selected {
                Some(items) => browser::normalize_browsers(&items)?,
                None => browser::BROWSERS.iter().map(ToString::to_string).collect(),
            };
            for item in status
                .browsers
                .iter()
                .filter(|item| selected.iter().any(|browser| browser == &item.browser))
            {
                let state = if item.installed {
                    theme.green("installed")
                } else {
                    theme.dim("not installed")
                };
                println!(
                    "  {:<13}: {state} {}",
                    item.browser,
                    theme.dim(&item.manifest.display().to_string())
                );
            }
            let live = vault_status(&paths);
            println!(
                "  {} {}",
                theme.dim("Vault        :"),
                live.colorize(&theme)
            );
            Ok(0)
        }
        BrowserAction::Uninstall(select) => {
            let removed = browser::uninstall_native_host(select.selection(), &home, platform_name)?;
            if removed.is_empty() {
                println!("{}", theme.dim("Nothing to remove."));
            } else {
                ui::print_ok(
                    &theme,
                    &format!(
                        "Removed {} native host file(s)/registry entry(ies).",
                        removed.len()
                    ),
                );
                for item in removed {
                    println!("  {item}");
                }
            }
            Ok(0)
        }
        BrowserAction::Build(build) => {
            let output = build.output;
            let built = browser::browser_build(&output)?;
            ui::print_ok(
                &theme,
                &format!("Browser extensions built in {}", output.display()),
            );
            println!(
                "  {} {}",
                theme.dim("Chrome/Chromium/Edge/Brave:"),
                built.chrome.display()
            );
            println!(
                "  {} {}",
                theme.dim("Firefox                 :"),
                built.firefox.display()
            );
            Ok(0)
        }
    }
}
