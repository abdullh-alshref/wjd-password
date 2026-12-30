//! Platform-specific filesystem helpers: private permissions, atomic writes,
//! best-effort secure deletion, and home directory resolution.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
#[cfg(not(unix))]
use std::time::SystemTime;

use rand_core::{OsRng, RngCore};
use zeroize::Zeroize;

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

/// macOS ships `/var`, `/tmp`, and `/etc` as root-level symlinks into
/// `/private`. Those fixed OS aliases are permitted so temporary directories
/// and system paths keep working; every other symlink component is rejected.
fn symlink_component_allowed(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        let mut components = path.components();
        matches!(components.next(), Some(Component::RootDir))
            && matches!(
                components.next(),
                Some(Component::Normal(name)) if name == "var" || name == "tmp" || name == "etc"
            )
            && components.next().is_none()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

fn invalid_symlink_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "refusing to follow symbolic link in private path",
    )
}

/// Check every existing component of `path` (including the final component)
/// for symbolic links. Missing trailing components are allowed because callers
/// may be about to create them.
pub fn ensure_no_symlink_components(path: &Path) -> io::Result<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => continue,
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::ParentDir => current.push(".."),
            Component::Normal(part) => current.push(part),
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !symlink_component_allowed(&current) {
                    return Err(invalid_symlink_error());
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn ensure_no_symlink_parents(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            return ensure_no_symlink_components(parent);
        }
    }
    Ok(())
}

/// Create missing directory components one at a time with `create_dir`,
/// refusing symbolic links (or non-directory files) at every existing
/// intermediate component instead of letting `create_dir_all` follow them.
fn create_dir_chain(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => continue,
            Component::Prefix(prefix) => {
                current.push(prefix.as_os_str());
                continue;
            }
            Component::RootDir => {
                current.push(component.as_os_str());
                continue;
            }
            Component::ParentDir => {
                current.push("..");
                continue;
            }
            Component::Normal(part) => current.push(part),
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    if symlink_component_allowed(&current) {
                        if !fs::metadata(&current)?.is_dir() {
                            return Err(io::Error::new(
                                io::ErrorKind::AlreadyExists,
                                "path component is not a directory",
                            ));
                        }
                    } else {
                        return Err(invalid_symlink_error());
                    }
                } else if !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "path component exists and is not a directory",
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                match fs::create_dir(&current) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(err) => return Err(err),
                }
                let meta = fs::symlink_metadata(&current)?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "directory path changed unexpectedly",
                    ));
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Create a directory hierarchy without following symbolic links and restrict
/// the final directory to the user.
pub fn secure_create_dir_all(path: &Path) -> io::Result<()> {
    create_dir_chain(path)?;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "private directory path changed unexpectedly",
        ));
    }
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

/// Validate the current Windows account name before embedding it in an
/// `icacls` grant argument. Rejects control characters and characters with
/// special meaning to `icacls` or command-line parsing (`:`, `;`, `*`, `?`,
/// quotes, path separators, and shell metacharacters) while still allowing
/// ordinary local account names, spaces, and common punctuation.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_valid_windows_account_name(user: &str) -> bool {
    !user.is_empty()
        && user.chars().count() <= 256
        && !user.starts_with('-')
        && user.chars().all(|ch| {
            !ch.is_control()
                && (!ch.is_whitespace() || ch == ' ')
                && !matches!(
                    ch,
                    '"' | '\''
                        | '\\'
                        | '/'
                        | ':'
                        | ';'
                        | ','
                        | '('
                        | ')'
                        | '&'
                        | '|'
                        | '<'
                        | '>'
                        | '%'
                        | '!'
                        | '^'
                        | '*'
                        | '?'
                        | '='
                        | '`'
                )
        })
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
    if !is_valid_windows_account_name(user) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "USERNAME contains unsupported characters; cannot apply a user-only Windows ACL",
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
        create_dir_chain(parent)?;
    }
    ensure_no_symlink_parents(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(invalid_symlink_error());
        }
        Ok(meta) if meta.is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "cannot overwrite a directory with a file",
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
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

/// Identity captured from `symlink_metadata` before opening a sensitive file.
/// On Unix this uses the device/inode pair so a path swapped between the
/// metadata check and the open is detected; elsewhere it falls back to
/// length/timestamps.
#[derive(Clone, Debug)]
pub struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    len: u64,
    #[cfg(not(unix))]
    created: Option<SystemTime>,
    #[cfg(not(unix))]
    modified: Option<SystemTime>,
}

impl FileIdentity {
    fn from_metadata(meta: &Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                len: meta.len(),
                created: meta.created().ok(),
                modified: meta.modified().ok(),
            }
        }
    }

    /// Strict comparison used right after opening a file (before any writes).
    fn matches_open(&self, meta: &Metadata) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            meta.dev() == self.dev && meta.ino() == self.ino
        }
        #[cfg(not(unix))]
        {
            meta.len() == self.len
                && meta.created().ok() == self.created
                && meta.modified().ok() == self.modified
        }
    }

    /// Comparison used when deciding whether a path still names the same file.
    /// On non-Unix platforms the modification time is excluded because the
    /// caller may have just overwritten the file in place.
    fn matches_path(&self, meta: &Metadata) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            meta.dev() == self.dev && meta.ino() == self.ino
        }
        #[cfg(not(unix))]
        {
            meta.len() == self.len && meta.created().ok() == self.created
        }
    }
}

/// Read a regular file without following symbolic links and with a hard upper
/// bound on its size. Returns the bytes and the identity of the opened file so
/// callers can perform race-safe cleanup later.
pub fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
) -> io::Result<(Vec<u8>, FileIdentity)> {
    ensure_no_symlink_parents(path)?;
    let link_meta = fs::symlink_metadata(path)?;
    if link_meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to follow symbolic link",
        ));
    }
    if !link_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    let identity = FileIdentity::from_metadata(&link_meta);
    if link_meta.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || !identity.matches_open(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file changed while opening",
        ));
    }
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    let mut bytes = Vec::with_capacity(meta.len().min(4096) as usize);
    let mut handle = file.take(max_bytes.saturating_add(1));
    handle.read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        bytes.zeroize();
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    Ok((bytes, identity))
}

fn overwrite_with_zeros(file: &mut File, len: u64) {
    let _ = file.seek(SeekFrom::Start(0));
    let zeros = [0u8; 8192];
    let mut remaining = len;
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

fn remove_if_same_identity(path: &Path, identity: &FileIdentity) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_file() && identity.matches_path(&meta) {
                match fs::remove_file(path) {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(err),
                }
            } else {
                Ok(())
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Best-effort overwrite with zeros followed by removal. Used for session files
/// containing cached derived keys and for other sensitive temporary files.
/// Symbolic links are never followed: a link entry is unlinked by itself and
/// its target is left untouched.
pub fn secure_unlink(path: &Path) -> io::Result<()> {
    ensure_no_symlink_parents(path)?;
    let link_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if !link_meta.file_type().is_file() {
        return match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        };
    }
    let identity = FileIdentity::from_metadata(&link_meta);
    let mut file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return remove_if_same_identity(path, &identity)
        }
        Err(err) => return Err(err),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || !identity.matches_open(&meta) {
        // The path was replaced between lstat and open; never overwrite the
        // swapped-in file.
        return Ok(());
    }
    overwrite_with_zeros(&mut file, meta.len());
    drop(file);
    remove_if_same_identity(path, &identity)
}

/// Overwrite and remove `path` only when it is still the exact regular file
/// identified by `identity` and its contents still equal `expected`. Used to
/// clean up expired/malformed session files without deleting a newer session
/// written concurrently by another process.
pub fn secure_unlink_if_unchanged(
    path: &Path,
    identity: &FileIdentity,
    expected: &[u8],
) -> io::Result<bool> {
    ensure_no_symlink_parents(path)?;
    let link_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    if !link_meta.file_type().is_file() || !identity.matches_open(&link_meta) {
        return Ok(false);
    }
    let mut file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file()
        || !identity.matches_open(&meta)
        || meta.len() != expected.len() as u64
    {
        return Ok(false);
    }
    let mut current = vec![0u8; expected.len()];
    if file.read_exact(&mut current).is_err() {
        current.zeroize();
        return Ok(false);
    }
    let same = current == expected;
    current.zeroize();
    if !same {
        return Ok(false);
    }
    overwrite_with_zeros(&mut file, meta.len());
    drop(file);
    remove_if_same_identity(path, identity)?;
    Ok(true)
}

#[cfg(unix)]
pub fn mode_bits(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    fs::symlink_metadata(path)
        .ok()
        .filter(|m| !m.file_type().is_symlink())
        .map(|m| m.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
pub fn mode_bits(_path: &Path) -> Option<u32> {
    None
}

/// Write non-secret files (for example, browser extension assets) atomically.
/// Refuses to write through a symbolic link at the destination path.
pub fn write_public_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    create_dir_chain(parent)?;
    ensure_no_symlink_parents(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to overwrite symbolic link",
            ));
        }
        Ok(meta) if meta.is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "cannot overwrite a directory with a file",
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let mut tmp_path = temp_path_for(path);
    let mut file = {
        let mut opened = None;
        for _ in 0..4 {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
            {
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
        file.write_all(data)?;
        file.flush()?;
        file.sync_all()
    })();
    drop(file);
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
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

/// Human-readable permission summary used by the welcome banner and doctor.
/// POSIX shows the octal modes; Windows reports whether the ACL is user-only.
pub fn permission_summary(path: &Path, is_dir: bool) -> String {
    #[cfg(unix)]
    {
        let _ = is_dir;
        match mode_bits(path) {
            Some(mode) => {
                let private = mode & 0o077 == 0;
                if private {
                    format!("{mode:04o}")
                } else {
                    format!("{mode:04o} (!)")
                }
            }
            None => "missing".to_string(),
        }
    }
    #[cfg(windows)]
    {
        match windows_acl_diagnostic(path) {
            Ok((true, detail)) => {
                let _ = is_dir;
                format!("ACL ok ({detail})")
            }
            Ok((false, _)) => "ACL too open (!)".to_string(),
            Err(_) => "ACL unchecked".to_string(),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, is_dir);
        "unchecked".to_string()
    }
}

/// Run `icacls` and determine whether the target is inherited-free and only
/// grants the current user. Returns `(is_private, summary)` for diagnostics.
#[cfg(windows)]
pub fn windows_acl_diagnostic(path: &Path) -> io::Result<(bool, String)> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = Command::new("icacls")
        .arg(path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            "icacls failed while inspecting permissions",
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let raw_user = std::env::var("USERNAME").unwrap_or_default();
    let trimmed_user = raw_user.trim();
    let user = if is_valid_windows_account_name(trimmed_user) {
        trimmed_user
    } else {
        ""
    };
    let inherited = text.contains("(I)");
    let has_user = !user.is_empty() && text.to_lowercase().contains(&user.to_lowercase());
    let broad_principals = ["Everyone", "BUILTIN\\Users", "Authenticated Users"];
    let has_broad = broad_principals
        .iter()
        .any(|principal| text.to_lowercase().contains(&principal.to_lowercase()));
    let private = has_user && !inherited && !has_broad;
    let summary = if user.is_empty() {
        "current user unknown".to_string()
    } else if private {
        format!("user-only: {user}")
    } else if inherited || has_broad {
        "inherited or broad entries present".to_string()
    } else {
        format!("user entry missing for {user}")
    };
    Ok((private, summary))
}

/// Compile-time/source embedded wordlist for passphrase generation.
pub const WORDLIST_RAW: &str = include_str!("wordlist.txt");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_read_rejects_symlinks_and_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("regular");
        fs::write(&regular, b"small").unwrap();
        let (bytes, _) = read_regular_file_bounded(&regular, 16).unwrap();
        assert_eq!(bytes, b"small");
        assert!(read_regular_file_bounded(&regular, 4).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = dir.path().join("target");
            fs::write(&target, b"secret-target").unwrap();
            let link = dir.path().join("link");
            symlink(&target, &link).unwrap();
            assert!(read_regular_file_bounded(&link, 1024).is_err());
            assert_eq!(fs::read(&target).unwrap(), b"secret-target");
        }
    }

    #[test]
    fn conditional_unlink_preserves_concurrently_replaced_session() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("session.json");
        fs::write(&path, b"old-session").unwrap();
        let (bytes, identity) = read_regular_file_bounded(&path, 1024).unwrap();

        // Simulate another process atomically writing a fresh session.
        let replacement = dir.path().join("replacement");
        fs::write(&replacement, b"new-session").unwrap();
        fs::rename(&replacement, &path).unwrap();

        let removed = secure_unlink_if_unchanged(&path, &identity, &bytes).unwrap();
        assert!(!removed);
        assert_eq!(fs::read(&path).unwrap(), b"new-session");

        // The matching unchanged file is still overwritten and removed.
        let (bytes, identity) = read_regular_file_bounded(&path, 1024).unwrap();
        assert!(secure_unlink_if_unchanged(&path, &identity, &bytes).unwrap());
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn private_directory_and_public_file_reject_symlinks() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        let link_dir = dir.path().join("link-dir");
        symlink(&real, &link_dir).unwrap();
        assert!(secure_create_dir_all(&link_dir).is_err());

        let target = dir.path().join("target");
        fs::write(&target, b"keep").unwrap();
        let link_file = dir.path().join("link-file");
        symlink(&target, &link_file).unwrap();
        assert!(write_public_file(&link_file, b"new").is_err());
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        assert!(atomic_write_private(&link_file, b"new", false).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"keep");
    }

    #[cfg(unix)]
    #[test]
    fn intermediate_symlinks_are_rejected_for_reads_writes_dirs_and_unlinks() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("vault.enc"), b"keep").unwrap();
        fs::write(real.join("manifest.json"), b"original").unwrap();
        let link = dir.path().join("linked-parent");
        symlink(&real, &link).unwrap();

        let nested = link.join("vault.enc");
        assert!(ensure_no_symlink_components(&nested).is_err());
        assert!(read_regular_file_bounded(&nested, 1024).is_err());
        assert!(atomic_write_private(&nested, b"overwrite", false).is_err());
        assert_eq!(fs::read(real.join("vault.enc")).unwrap(), b"keep");
        assert!(write_public_file(&link.join("public.txt"), b"x").is_err());
        assert!(!real.join("public.txt").exists());
        assert!(secure_create_dir_all(&link.join("nested-dir")).is_err());
        assert!(!real.join("nested-dir").exists());
        assert!(secure_unlink(&nested).is_err());
        assert_eq!(fs::read(real.join("vault.enc")).unwrap(), b"keep");

        // A symlink inside an otherwise real directory is rejected too.
        let swapped = real.join("manifest.json");
        fs::remove_file(&swapped).unwrap();
        let elsewhere = dir.path().join("elsewhere.json");
        fs::write(&elsewhere, b"target").unwrap();
        symlink(&elsewhere, &swapped).unwrap();
        assert!(write_public_file(&swapped, b"new").is_err());
        assert_eq!(fs::read(&elsewhere).unwrap(), b"target");
    }

    #[test]
    fn atomic_public_writes_replace_atomically_without_temp_leftovers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.enc");
        fs::write(&path, b"old").unwrap();
        let payload = vec![b'x'; 4096];
        atomic_write_private(&path, &payload, true).unwrap();
        assert_eq!(fs::read(&path).unwrap(), payload);
        #[cfg(unix)]
        assert_eq!(mode_bits(&path), Some(0o600));
        let leftovers: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");

        let public = dir.path().join("public.txt");
        write_public_file(&public, b"one").unwrap();
        write_public_file(&public, b"two").unwrap();
        assert_eq!(fs::read(&public).unwrap(), b"two");
        let nested = dir.path().join("a").join("b").join("public.txt");
        write_public_file(&nested, b"nested").unwrap();
        assert_eq!(fs::read(&nested).unwrap(), b"nested");

        let directory_target = dir.path().join("target-dir");
        fs::create_dir(&directory_target).unwrap();
        assert!(write_public_file(&directory_target, b"nope").is_err());
        assert!(atomic_write_private(&directory_target, b"nope", false).is_err());
    }

    #[test]
    fn windows_acl_account_name_validation_rejects_injection_characters() {
        assert!(is_valid_windows_account_name("Alice"));
        assert!(is_valid_windows_account_name("alice.smith"));
        assert!(is_valid_windows_account_name("John Doe"));
        assert!(is_valid_windows_account_name("user_1-$@"));
        for bad in [
            "",
            "-start",
            "alice\nbob",
            "alice\u{0000}bob",
            "alice:bob",
            "alice;bob",
            "alice&calc",
            "alice|bob",
            "alice\"bob",
            "alice'bob",
            "alice(bob)",
            "alice%PATH%",
            "alice!bob",
            "alice/bob",
            "alice\\bob",
        ] {
            assert!(
                !is_valid_windows_account_name(bad),
                "must reject account name {bad:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn secure_unlink_overwrites_contents_before_unlinking() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("session.json");
        let hardlink = dir.path().join("session-hardlink.json");
        fs::write(&path, b"session-keys-secret").unwrap();
        fs::hard_link(&path, &hardlink).unwrap();
        secure_unlink(&path).unwrap();
        assert!(!path.exists());
        let remaining = fs::read(&hardlink).unwrap();
        assert_eq!(remaining.len(), b"session-keys-secret".len());
        assert!(remaining.iter().all(|byte| *byte == 0));
    }

    #[cfg(unix)]
    #[test]
    fn secure_unlink_removes_symlink_without_touching_target() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"do-not-zero").unwrap();
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();
        secure_unlink(&link).unwrap();
        assert!(!link.exists());
        assert_eq!(fs::read(&target).unwrap(), b"do-not-zero");
    }
}
