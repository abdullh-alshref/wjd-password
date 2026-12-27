//! Clipboard integration with automatic best-effort clearing.

use std::env;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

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

pub fn copy_to_clipboard(secret: &str) -> Result<()> {
    let mut clipboard = arboard::Clipboard::new()
        .map_err(|err| Error::msg(format!("Clipboard unavailable: {err}")))?;
    clipboard
        .set_text(secret.to_string())
        .map_err(|err| Error::msg(format!("Could not write to clipboard: {err}")))?;
    Ok(())
}

/// Check whether a clipboard backend can be initialized on this machine.
pub fn clipboard_available() -> bool {
    arboard::Clipboard::new().is_ok()
}

fn clear_clipboard() -> bool {
    match arboard::Clipboard::new() {
        Ok(mut clipboard) => clipboard.set_text(String::new()).is_ok(),
        Err(_) => false,
    }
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
        .arg(CLIPBOARD_CLEAR_COMMAND)
        .arg("--delay")
        .arg(delay_secs.to_string())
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
    let text = match arboard::Clipboard::new().and_then(|mut cb| cb.get_text()) {
        Ok(text) => Zeroizing::new(text),
        Err(_) => return Ok(()),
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
}
