//! First-run onboarding guide delivery.
//!
//! The guide is bundled into the binary as plain local files. It is opened at
//! most once using a marker in the private data directory. Launching is
//! deliberately fail-safe: only a validated regular local file is passed to a
//! fixed platform opener (never a shell), and headless/SSH/root sessions fall
//! back to printing the path. `--no-open` and `WJD_NO_GUIDE` opt out.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{Error, Result};
use crate::extension_assets;
use crate::platform;

/// Marker written after the first guide delivery attempt.
pub const GUIDE_MARKER: &str = ".guide_shown";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuideAction {
    /// `--no-open` or `WJD_NO_GUIDE` was set.
    Suppressed,
    /// The marker already existed from an earlier run.
    AlreadyShown,
    /// The local guide was handed to the desktop opener.
    Opened(PathBuf),
    /// The guide path should be printed for manual opening.
    Printed(PathBuf),
    /// The guide could not be materialized or validated.
    Unavailable,
}

pub fn marker_path(data_dir: &Path) -> PathBuf {
    data_dir.join(GUIDE_MARKER)
}

pub fn guide_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("guide").join("guide.html")
}

fn suppressed(explicit_no_open: bool) -> bool {
    if explicit_no_open {
        return true;
    }
    env::var_os("WJD_NO_GUIDE")
        .map(|value| !value.is_empty())
        .unwrap_or(false)
}

fn marker_exists(marker: &Path) -> bool {
    fs::symlink_metadata(marker).is_ok()
}

fn validate_local_file(path: &Path) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Error::msg(
            "guide path is not a regular local file; refusing to open it",
        ));
    }
    let canonical = fs::canonicalize(path)?;
    if !canonical.is_absolute() {
        return Err(Error::msg("guide path is not absolute"));
    }
    let canonical_meta = fs::metadata(&canonical)?;
    if !canonical_meta.is_file() {
        return Err(Error::msg("guide path is not a regular file"));
    }
    let text = canonical
        .to_str()
        .ok_or_else(|| Error::msg("guide path is not valid UTF-8"))?;
    if text.chars().any(char::is_control) {
        return Err(Error::msg(
            "guide path contains control characters; refusing to open it",
        ));
    }
    Ok(canonical)
}

fn ssh_session() -> bool {
    ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"]
        .iter()
        .any(|name| {
            env::var_os(name)
                .map(|value| !value.is_empty())
                .unwrap_or(false)
        })
}

fn graphical_session_available() -> bool {
    if ssh_session() {
        return false;
    }
    #[cfg(windows)]
    {
        let session = env::var("SESSIONNAME").unwrap_or_default();
        if session.eq_ignore_ascii_case("Services") {
            return false;
        }
        true
    }
    #[cfg(target_os = "macos")]
    {
        true
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let display = env::var_os("DISPLAY")
            .map(|value| !value.is_empty())
            .unwrap_or(false);
        let wayland = env::var_os("WAYLAND_DISPLAY")
            .map(|value| !value.is_empty())
            .unwrap_or(false);
        display || wayland
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

#[cfg(unix)]
fn is_root() -> bool {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid has no arguments, no preconditions, and only reads the
    // effective user ID of the current process.
    unsafe { geteuid() == 0 }
}

#[cfg(not(unix))]
fn is_root() -> bool {
    false
}

#[cfg(windows)]
fn is_elevated() -> bool {
    #[link(name = "shell32")]
    extern "system" {
        fn IsUserAnAdmin() -> i32;
    }
    // SAFETY: IsUserAnAdmin has no arguments or preconditions and only reports
    // whether the current process token has administrator privileges.
    unsafe { IsUserAnAdmin() != 0 }
}

#[cfg(not(windows))]
fn is_elevated() -> bool {
    false
}

#[cfg(target_os = "macos")]
fn launch_file(path: &Path) -> bool {
    Command::new("open")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_ok()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn launch_file(path: &Path) -> bool {
    Command::new("xdg-open")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_ok()
}

#[cfg(windows)]
fn launch_file(path: &Path) -> bool {
    use std::ffi::{c_void, OsStr};
    use std::iter;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show_cmd: i32,
        ) -> *mut c_void;
    }

    fn wide(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain(iter::once(0)).collect()
    }

    let operation = wide(OsStr::new("open"));
    let file = wide(path.as_os_str());
    // SAFETY: both wide strings are null-terminated and remain alive for the
    // duration of the call; ShellExecuteW does not retain the pointers.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            operation.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        )
    };
    (result as isize) > 32
}

#[cfg(not(any(unix, windows)))]
fn launch_file(_path: &Path) -> bool {
    false
}

/// Materialize and deliver the offline guide at most once per data directory.
/// Never returns an error: onboarding is best-effort and must not break the
/// command that triggered it.
pub fn show_once(data_dir: &Path, explicit_no_open: bool) -> GuideAction {
    let marker = marker_path(data_dir);
    if marker_exists(&marker) {
        return GuideAction::AlreadyShown;
    }

    // Always materialise the bundled guide before checking the opt-out so
    // that the fallback path printed by the CLI is real and useful even when
    // auto-open is disabled.
    if platform::secure_create_dir_all(data_dir).is_err() {
        return GuideAction::Unavailable;
    }
    let guide_path = match extension_assets::write_guide_files(&data_dir.join("guide")) {
        Ok(path) => path,
        Err(_) => return GuideAction::Unavailable,
    };
    let validated = match validate_local_file(&guide_path) {
        Ok(path) => path,
        Err(_) => return GuideAction::Unavailable,
    };
    if suppressed(explicit_no_open) {
        return GuideAction::Suppressed;
    }
    if platform::atomic_write_private(&marker, b"shown\n", true).is_err() {
        return GuideAction::Printed(validated);
    }
    if !graphical_session_available() || is_root() || is_elevated() {
        return GuideAction::Printed(validated);
    }
    if launch_file(&validated) {
        GuideAction::Opened(validated)
    } else {
        GuideAction::Printed(validated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guide_paths_live_under_the_private_data_directory() {
        let base = Path::new("/tmp/example-wjd-home");
        assert_eq!(
            marker_path(base),
            PathBuf::from("/tmp/example-wjd-home/.guide_shown")
        );
        assert_eq!(
            guide_file_path(base),
            PathBuf::from("/tmp/example-wjd-home/guide/guide.html")
        );
    }

    #[test]
    fn suppressed_and_existing_markers_stay_quiet_and_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let marker = marker_path(&data_dir);

        // Opt-out still materialises the local guide for the printed path but
        // must not create the first-run marker.
        assert_eq!(show_once(&data_dir, true), GuideAction::Suppressed);
        assert!(guide_file_path(&data_dir).is_file());
        assert!(!marker.exists());

        // An existing marker short-circuits before touching anything again.
        fs::write(&marker, "shown\n").unwrap();
        assert_eq!(show_once(&data_dir, false), GuideAction::AlreadyShown);
        assert_eq!(show_once(&data_dir, true), GuideAction::AlreadyShown);
    }

    #[test]
    fn local_guide_validation_rejects_directories_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("guide.html");
        fs::write(&file, "ok").unwrap();
        let canonical = validate_local_file(&file).unwrap();
        assert!(canonical.is_absolute());
        assert_eq!(canonical.file_name(), file.file_name());

        let directory = dir.path().join("folder");
        fs::create_dir_all(&directory).unwrap();
        assert!(validate_local_file(&directory).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = dir.path().join("guide-link.html");
            symlink(&file, &link).unwrap();
            assert!(validate_local_file(&link).is_err());
        }
    }
}
