//! Platform-specific filesystem helpers: private permissions, atomic writes,
//! best-effort secure deletion, and home directory resolution.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use rand_core::{OsRng, RngCore};

/// Enable ANSI escape processing on Windows console handles. Returns `false`
/// when Virtual Terminal processing is unavailable (for example, legacy
/// consoles) so callers can fall back to plain text instead of printing raw
/// escape sequences such as `←[36m`.
#[cfg(windows)]
pub fn enable_virtual_terminal() -> bool {
    use std::ffi::c_void;

    const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5; // (DWORD)-11
    const STD_ERROR_HANDLE: u32 = 0xFFFF_FFF4; // (DWORD)-12
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(std_handle: u32) -> *mut c_void;
        fn GetConsoleMode(console_handle: *mut c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(console_handle: *mut c_void, mode: u32) -> i32;
    }

    // SAFETY: These Win32 console APIs only inspect/modify the current
    // process's standard handles; pointers come from stack locals that
    // outlive the calls, and null/invalid handles are skipped.
    unsafe {
        for std_handle in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let handle = GetStdHandle(std_handle);
            if handle.is_null() || handle as isize == -1 {
                continue;
            }
            let mut mode: u32 = 0;
            if GetConsoleMode(handle, &mut mode) == 0 {
                // Not a console (pipe/file/redirect); no styling is needed.
                continue;
            }
            if mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
                continue;
            }
            if SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0 {
                return false;
            }
        }
    }
    true
}

#[cfg(not(windows))]
pub fn enable_virtual_terminal() -> bool {
    true
}

/// Resolve the current user's home directory using environment variables.
pub fn home_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home);
    }
    #[cfg(windows)]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return PathBuf::from(profile);
        }
        if let (Some(drive), Some(path)) = (
            std::env::var_os("HOMEDRIVE").filter(|v| !v.is_empty()),
            std::env::var_os("HOMEPATH").filter(|v| !v.is_empty()),
        ) {
            let mut base = PathBuf::from(drive);
            base.push(path);
            return base;
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Create a directory hierarchy and restrict the final directory to the user.
pub fn secure_create_dir_all(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    secure_dir_permissions(path)
}

#[cfg(unix)]
pub fn secure_dir_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
pub fn secure_dir_permissions(path: &Path) -> io::Result<()> {
    apply_windows_acl(path, true)
}

#[cfg(unix)]
pub fn private_file_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
pub fn private_file_permissions(path: &Path) -> io::Result<()> {
    apply_windows_acl(path, false)
}

/// Restrict a path to the current user on Windows using `icacls`. Fails
/// closed when the ACL cannot be applied so secrets are never written with
/// inherited permissions.
#[cfg(windows)]
pub fn apply_windows_acl(path: &Path, is_dir: bool) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let user = std::env::var("USERNAME").map_err(|_| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "USERNAME is not set; cannot apply a user-only Windows ACL",
        )
    })?;
    let user = user.trim();
    if user.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "USERNAME is empty; cannot apply a user-only Windows ACL",
        ));
    }
    let grant = if is_dir {
        format!("{user}:(OI)(CI)F")
    } else {
        format!("{user}:F")
    };
    let status = Command::new("icacls")
        .arg(path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(&grant)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()?;
    if !status.success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "icacls failed to restrict permissions on {} ({status})",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn apply_windows_acl(_path: &Path, _is_dir: bool) -> io::Result<()> {
    Ok(())
}

fn temp_path_for(path: &Path) -> PathBuf {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("wjd-file");
    let mut rng = OsRng;
    let suffix = rng.next_u64();
    parent.join(format!(".{name}.tmp.{}.{suffix:016x}", std::process::id()))
}

fn open_private_temp(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0000_0080); // FILE_ATTRIBUTE_NORMAL
    }
    options.open(path)
}

/// Atomically write `data` to `path` with `0600` permissions on POSIX and
/// user-only ACLs on Windows. When `secure_parent` is true, the parent
/// directory is created/restricted to `0700`.
pub fn atomic_write_private(path: &Path, data: &[u8], secure_parent: bool) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if secure_parent {
        secure_create_dir_all(parent)?;
    } else {
        fs::create_dir_all(parent)?;
    }

    let mut tmp_path = temp_path_for(path);
    let file = {
        let mut opened = None;
        for _ in 0..4 {
            match open_private_temp(&tmp_path) {
                Ok(file) => {
                    opened = Some(file);
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    tmp_path = temp_path_for(path);
                }
                Err(err) => return Err(err),
            }
        }
        opened.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not allocate a unique temporary file",
            )
        })?
    };

    let write_result = (|| -> io::Result<()> {
        let mut handle = &file;
        handle.write_all(data)?;
        handle.flush()?;
        handle.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_result {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = private_file_permissions(&tmp_path) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent() {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
    Ok(())
}

/// Best-effort overwrite with zeros followed by removal. Used for session files
/// containing cached derived keys and for other sensitive temporary files.
pub fn secure_unlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_file() {
                if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
                    let zeros = [0u8; 8192];
                    let mut remaining = meta.len();
                    while remaining > 0 {
                        let chunk = remaining.min(zeros.len() as u64) as usize;
                        if file.write_all(&zeros[..chunk]).is_err() {
                            break;
                        }
                        remaining -= chunk as u64;
                    }
                    let _ = file.flush();
                    let _ = file.sync_all();
                }
            }
            fs::remove_file(path)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(unix)]
pub fn mode_bits(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
pub fn mode_bits(_path: &Path) -> Option<u32> {
    None
}

/// Write non-secret files (for example, browser extension assets).
pub fn write_public_file(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = File::create(path)?;
    file.write_all(data)?;
    file.flush()?;
    Ok(())
}

/// Compile-time/source embedded wordlist for passphrase generation.
pub const WORDLIST_RAW: &str = include_str!("wordlist.txt");
