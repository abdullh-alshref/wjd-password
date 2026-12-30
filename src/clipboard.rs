//! Clipboard integration with automatic best-effort clearing.
//!
//! On Linux and macOS the native command-line clipboard utilities are preferred
//! (`wl-copy`/`wl-paste`, `xclip`, `xsel`, `pbcopy`/`pbpaste`) so headless,
//! Wayland, and X11 sessions all have a deterministic path. Windows uses
//! PowerShell's clipboard cmdlets. `arboard` remains a best-effort fallback.
//! Secrets are always passed over stdin, never in command-line arguments or
//! environment variables, and auto-clear verifies a SHA-256 digest before
//! touching the clipboard.

use std::env;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

pub const DEFAULT_CLIPBOARD_TTL_SECS: u64 = 20;
pub const CLIPBOARD_CLEAR_COMMAND: &str = "__clipboard-clear";

/// Configured auto-clear delay in seconds (`WJD_CLIPBOARD_TTL`, default 20).
/// A value of `0` disables the automatic clearer.
pub fn clipboard_ttl_secs() -> u64 {
    env::var("WJD_CLIPBOARD_TTL")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_CLIPBOARD_TTL_SECS)
}

pub fn sha256_hex(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Validate and normalize a 64-character SHA-256 hex digest to lowercase.
pub fn normalize_digest_hex(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

pub fn clipboard_matches_digest(text: &str, digest_hex: &str) -> bool {
    if digest_hex.len() != 64 || !digest_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let actual = sha256_hex(text);
    constant_time_eq(actual.as_bytes(), digest_hex.as_bytes())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn env_nonempty(name: &str) -> bool {
    env::var_os(name)
        .map(|value| !value.is_empty())
        .unwrap_or(false)
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let paths = env::var_os("PATH")?;
    for dir in env::split_paths(&paths) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn find_powershell() -> Option<PathBuf> {
    if let Some(found) = find_in_path("powershell.exe").or_else(|| find_in_path("pwsh.exe")) {
        return Some(found);
    }
    let system_root = env::var_os("SystemRoot")?;
    let candidate = PathBuf::from(system_root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    is_executable_file(&candidate).then_some(candidate)
}

#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
enum Backend {
    WlClipboard { copy: PathBuf, paste: PathBuf },
    Xclip(PathBuf),
    Xsel(PathBuf),
    MacPasteboard { copy: PathBuf, paste: PathBuf },
    PowerShell(PathBuf),
}

impl Backend {
    fn label(&self) -> &'static str {
        match self {
            Self::WlClipboard { .. } => "wl-copy",
            Self::Xclip(_) => "xclip",
            Self::Xsel(_) => "xsel",
            Self::MacPasteboard { .. } => "pbcopy",
            Self::PowerShell(_) => "powershell",
        }
    }

    fn write(&self, text: &str) -> std::io::Result<bool> {
        let mut command = match self {
            Self::WlClipboard { copy, .. } => Command::new(copy),
            Self::Xclip(program) => {
                let mut cmd = Command::new(program);
                cmd.args(["-selection", "clipboard", "-in"]);
                cmd
            }
            Self::Xsel(program) => {
                let mut cmd = Command::new(program);
                cmd.args(["--clipboard", "--input"]);
                cmd
            }
            Self::MacPasteboard { copy, .. } => Command::new(copy),
            Self::PowerShell(program) => {
                let mut cmd = Command::new(program);
                cmd.args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "$v=[Console]::In.ReadToEnd(); Set-Clipboard -Value $v",
                ]);
                cmd
            }
        };
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = command.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            if stdin.write_all(text.as_bytes()).is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return Ok(false);
            }
        }
        Ok(child.wait()?.success())
    }

    fn read(&self) -> std::io::Result<Option<Zeroizing<String>>> {
        let mut command = match self {
            Self::WlClipboard { paste, .. } => {
                let mut cmd = Command::new(paste);
                cmd.arg("--no-newline");
                cmd
            }
            Self::Xclip(program) => {
                let mut cmd = Command::new(program);
                cmd.args(["-selection", "clipboard", "-out"]);
                cmd
            }
            Self::Xsel(program) => {
                let mut cmd = Command::new(program);
                cmd.args(["--clipboard", "--output"]);
                cmd
            }
            Self::MacPasteboard { paste, .. } => Command::new(paste),
            Self::PowerShell(program) => {
                let mut cmd = Command::new(program);
                cmd.args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "[Console]::Out.Write((Get-Clipboard -Raw))",
                ]);
                cmd
            }
        };
        let output = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()?;
        if !output.status.success() {
            return Ok(None);
        }
        match String::from_utf8(output.stdout) {
            Ok(text) => Ok(Some(Zeroizing::new(text))),
            Err(err) => {
                let mut bytes = err.into_bytes();
                bytes.zeroize();
                Ok(None)
            }
        }
    }
}

fn detect_command_backend() -> Option<Backend> {
    #[cfg(target_os = "linux")]
    {
        if env_nonempty("WAYLAND_DISPLAY") {
            if let (Some(copy), Some(paste)) = (find_in_path("wl-copy"), find_in_path("wl-paste")) {
                return Some(Backend::WlClipboard { copy, paste });
            }
        }
        if env_nonempty("DISPLAY") {
            if let Some(program) = find_in_path("xclip") {
                return Some(Backend::Xclip(program));
            }
            if let Some(program) = find_in_path("xsel") {
                return Some(Backend::Xsel(program));
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let (Some(copy), Some(paste)) = (find_in_path("pbcopy"), find_in_path("pbpaste")) {
            return Some(Backend::MacPasteboard { copy, paste });
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(program) = find_powershell() {
            return Some(Backend::PowerShell(program));
        }
    }
    None
}

fn write_with_arboard(text: &str) -> std::result::Result<(), String> {
    let mut clipboard =
        arboard::Clipboard::new().map_err(|err| format!("Clipboard unavailable: {err}"))?;
    clipboard
        .set_text(text.to_string())
        .map_err(|err| format!("Could not write to clipboard: {err}"))
}

pub fn copy_to_clipboard(secret: &str) -> Result<()> {
    if let Some(backend) = detect_command_backend() {
        match backend.write(secret) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(err) => {
                // Fall through to arboard, but keep the command failure in mind.
                let _ = err;
            }
        }
    }
    write_with_arboard(secret).map_err(Error::msg)
}

/// Human-readable name of the active clipboard backend, for diagnostics.
pub fn backend_label() -> &'static str {
    if let Some(backend) = detect_command_backend() {
        return backend.label();
    }
    if arboard::Clipboard::new().is_ok() {
        return "arboard";
    }
    "unavailable"
}

/// Check whether a clipboard backend can be initialized on this machine.
pub fn clipboard_available() -> bool {
    detect_command_backend().is_some() || arboard::Clipboard::new().is_ok()
}

fn read_clipboard() -> Option<Zeroizing<String>> {
    if let Some(backend) = detect_command_backend() {
        if let Ok(Some(text)) = backend.read() {
            return Some(text);
        }
    }
    arboard::Clipboard::new()
        .ok()
        .and_then(|mut clipboard| clipboard.get_text().ok())
        .map(Zeroizing::new)
}

fn clear_clipboard() -> bool {
    if let Some(backend) = detect_command_backend() {
        if matches!(backend.write(""), Ok(true)) {
            return true;
        }
    }
    arboard::Clipboard::new()
        .map(|mut clipboard| clipboard.set_text(String::new()).is_ok())
        .unwrap_or(false)
}

fn clipboard_clear_command_args(delay_secs: u64) -> Vec<String> {
    vec![
        CLIPBOARD_CLEAR_COMMAND.to_string(),
        "--delay".to_string(),
        delay_secs.to_string(),
    ]
}

/// Spawn a detached background process that waits `delay_secs` and clears the
/// clipboard only when it still contains the secret whose SHA-256 digest is
/// provided on the child's stdin. The secret itself is never placed in process
/// arguments or environment variables.
pub fn schedule_clipboard_clear(secret: &str, delay_secs: u64) -> Result<bool> {
    if delay_secs == 0 {
        return Ok(false);
    }
    schedule_clipboard_clear_digest(&sha256_hex(secret), delay_secs)
}

/// Spawn a detached background process that waits `delay_secs` and clears the
/// clipboard only if it still matches `digest` (64-character SHA-256 hex).
/// Accepts either hex case and passes the normalized digest on stdin.
pub fn schedule_clipboard_clear_digest(digest: &str, delay_secs: u64) -> Result<bool> {
    if delay_secs == 0 {
        return Ok(false);
    }
    let digest = Zeroizing::new(
        normalize_digest_hex(digest).ok_or_else(|| Error::msg("Invalid clipboard digest."))?,
    );
    let exe = env::current_exe()?;
    let mut command = Command::new(exe);
    command
        .args(clipboard_clear_command_args(delay_secs))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }

    let mut child = command
        .spawn()
        .map_err(|err| Error::msg(format!("Could not schedule clipboard clear: {err}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(digest.as_bytes());
        let _ = stdin.write_all(b"\n");
        let _ = stdin.flush();
    }
    // Intentionally do not wait: the child lives briefly in the background.
    drop(child);
    Ok(true)
}

/// Copy `secret` and schedule background auto-clear. Returns whether a clearer
/// was scheduled.
pub fn copy_secret(secret: &str, ttl_secs: u64) -> Result<bool> {
    copy_to_clipboard(secret)?;
    if ttl_secs == 0 {
        return Ok(false);
    }
    Ok(schedule_clipboard_clear(secret, ttl_secs).unwrap_or(false))
}

/// Entry point for the hidden `__clipboard-clear` subcommand. Reads the digest
/// from stdin, sleeps, and clears the clipboard only on a digest match.
pub fn run_clipboard_clear(delay_secs: u64) -> Result<()> {
    run_clipboard_clear_with_digest(delay_secs, None)
}

/// Clear the clipboard after `delay_secs` only when it still contains the
/// secret identified by `digest` (a 64-character SHA-256 hex string). When no
/// digest is supplied it is read from stdin, keeping it out of process
/// arguments and shell history.
pub fn run_clipboard_clear_with_digest(delay_secs: u64, digest: Option<&str>) -> Result<()> {
    let normalized = Zeroizing::new(
        match digest {
            Some(given) => normalize_digest_hex(given),
            None => {
                let mut line = Zeroizing::new(String::new());
                std::io::stdin().read_line(&mut line)?;
                normalize_digest_hex(line.as_str())
            }
        }
        .ok_or_else(|| Error::msg("Invalid clipboard digest."))?,
    );
    if delay_secs > 0 {
        std::thread::sleep(Duration::from_secs(delay_secs));
    }
    let Some(text) = read_clipboard() else {
        return Ok(());
    };
    if clipboard_matches_digest(&text, normalized.as_str()) {
        let _ = clear_clipboard();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_matching_only_clears_matching_secret() {
        let secret = "correct-horse-battery-staple";
        let digest = sha256_hex(secret);
        assert_eq!(digest.len(), 64);
        assert!(clipboard_matches_digest(secret, &digest));
        assert!(!clipboard_matches_digest("different secret", &digest));
        assert!(!clipboard_matches_digest(secret, "not-a-digest"));
        assert!(!clipboard_matches_digest(secret, &digest.to_uppercase()));
    }

    #[test]
    fn zero_delay_does_not_spawn_clearer() {
        assert!(!schedule_clipboard_clear("secret", 0).unwrap());
        assert!(!schedule_clipboard_clear_digest("not-a-digest", 0).unwrap());
    }

    #[test]
    fn digest_normalization_accepts_only_sha256_hex() {
        let digest = sha256_hex("correct-horse");
        assert_eq!(
            normalize_digest_hex(&format!("  {}\n", digest.to_ascii_uppercase())),
            Some(digest.clone())
        );
        assert_eq!(normalize_digest_hex(&"a".repeat(63)), None);
        assert_eq!(normalize_digest_hex(&"g".repeat(64)), None);
        assert_eq!(normalize_digest_hex(""), None);
    }

    #[test]
    fn invalid_digest_is_rejected_before_spawning() {
        assert!(schedule_clipboard_clear_digest("not-a-digest", 5).is_err());
        assert!(run_clipboard_clear_with_digest(0, Some("not-a-digest")).is_err());
    }

    #[test]
    fn scheduler_command_line_only_passes_delay_and_reads_digest_from_stdin() {
        let args = clipboard_clear_command_args(20);
        assert_eq!(args, vec!["__clipboard-clear", "--delay", "20"]);
        let digest = sha256_hex("super-secret");
        assert!(args.iter().all(|arg| !arg.contains(&digest)));
        assert!(args.iter().all(|arg| !arg.contains("--digest")));
    }

    #[cfg(unix)]
    #[test]
    fn backend_passes_special_character_secret_only_via_stdin() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let stdin_capture = dir.path().join("stdin.bin");
        let argv_capture = dir.path().join("argv.txt");
        let script = dir.path().join("fake-clipboard");
        let body = format!(
            "#!/bin/sh\ncat > \"{}\"\nprintf '%s\\n' \"$@\" > \"{}\"\n",
            stdin_capture.display(),
            argv_capture.display()
        );
        fs::write(&script, body).unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o700);
        fs::set_permissions(&script, perms).unwrap();

        let secret = "p%&!$`'\"\\ $(touch pwned); echo 'x'";
        let backend = Backend::Xclip(script.clone());
        assert!(backend.write(secret).unwrap());
        assert_eq!(fs::read_to_string(&stdin_capture).unwrap(), secret);
        let argv = fs::read_to_string(&argv_capture).unwrap();
        assert_eq!(argv, "-selection\nclipboard\n-in\n");
        assert!(!argv.contains(secret));
        assert!(!argv.contains("touch"));
        assert!(!dir.path().join("pwned").exists());

        let second = "% & ! $ \\ ` \" '";
        assert!(backend.write(second).unwrap());
        assert_eq!(fs::read_to_string(&stdin_capture).unwrap(), second);
        assert_eq!(
            fs::read_to_string(&argv_capture).unwrap(),
            "-selection\nclipboard\n-in\n"
        );

        // The read path also uses fixed arguments and returns stdout verbatim.
        let fake_paste = dir.path().join("fake-read");
        fs::write(&fake_paste, "#!/bin/sh\nprintf 'read-secret'\n").unwrap();
        let mut perms = fs::metadata(&fake_paste).unwrap().permissions();
        perms.set_mode(0o700);
        fs::set_permissions(&fake_paste, perms).unwrap();
        let read_backend = Backend::WlClipboard {
            copy: script,
            paste: fake_paste,
        };
        let text = read_backend.read().unwrap().unwrap();
        assert_eq!(text.as_str(), "read-secret");
    }

    #[test]
    fn backend_labels_are_stable() {
        let fake = PathBuf::from("/usr/bin/fake");
        assert_eq!(
            Backend::WlClipboard {
                copy: fake.clone(),
                paste: fake.clone()
            }
            .label(),
            "wl-copy"
        );
        assert_eq!(Backend::Xclip(fake.clone()).label(), "xclip");
        assert_eq!(Backend::Xsel(fake.clone()).label(), "xsel");
        assert_eq!(
            Backend::MacPasteboard {
                copy: fake.clone(),
                paste: fake
            }
            .label(),
            "pbcopy"
        );
        assert_eq!(
            Backend::PowerShell(PathBuf::from("powershell.exe")).label(),
            "powershell"
        );
    }
}
