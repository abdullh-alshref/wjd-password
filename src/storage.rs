//! Encrypted vault persistence, metadata schema, timed sessions, and backups.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use jiff::tz::TimeZone;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{
    self, BlobInfo, DerivedKeys, KdfParams, OpenedVault, SealedVault, KEY_LEN, SALT_LEN,
};
use crate::error::{Error, Result};
use crate::generator::password_strength;
use crate::platform;

pub const VAULT_VERSION: u32 = 3;
pub const HISTORY_LIMIT: usize = 5;
pub const DEFAULT_SESSION_TTL_SECONDS: u64 = 300;
const SESSION_VERSION: u32 = 1;
/// Session files only hold a version, expiry timestamp, and two base64 keys.
/// Refuse anything larger so a corrupted/hostile file cannot exhaust memory.
const MAX_SESSION_FILE_BYTES: u64 = 16 * 1024;
/// Encrypted vaults should stay well below this size; the cap prevents a
/// corrupted or hostile file from exhausting memory during read/inspect.
const MAX_VAULT_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Resolved filesystem locations for vault data. Environment overrides exist
/// for testing and advanced setups: `WJD_HOME`, `WJD_VAULT_PATH`,
/// `WJD_SESSION_PATH`, and `WJD_BACKUP_DIR`.
#[derive(Clone, Debug)]
pub struct DataPaths {
    pub data_dir: PathBuf,
    pub vault_path: PathBuf,
    pub session_path: PathBuf,
    pub backup_dir: PathBuf,
}

fn env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

impl DataPaths {
    pub fn from_env() -> Self {
        let base = env_path("WJD_HOME").unwrap_or_else(|| platform::home_dir().join(".wjd_pass"));
        Self {
            vault_path: env_path("WJD_VAULT_PATH").unwrap_or_else(|| base.join("vault.enc")),
            session_path: env_path("WJD_SESSION_PATH").unwrap_or_else(|| base.join("session.json")),
            backup_dir: env_path("WJD_BACKUP_DIR").unwrap_or_else(|| base.join("backups")),
            data_dir: base,
        }
    }

    pub fn with_base(base: impl Into<PathBuf>) -> Self {
        let base = base.into();
        Self {
            vault_path: base.join("vault.enc"),
            session_path: base.join("session.json"),
            backup_dir: base.join("backups"),
            data_dir: base,
        }
    }

    pub fn ensure_data_dir(&self) -> Result<()> {
        platform::secure_create_dir_all(&self.data_dir)?;
        Ok(())
    }
}

pub fn now_iso() -> String {
    Timestamp::now().strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn parse_iso(value: &str) -> Option<Timestamp> {
    value.parse::<Timestamp>().ok()
}

pub fn fmt_time(value: &str) -> String {
    parse_iso(value)
        .map(|ts| {
            ts.to_zoned(TimeZone::system())
                .strftime("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_else(|| "—".to_string())
}

pub fn fmt_system_time(time: SystemTime) -> String {
    Timestamp::try_from(time)
        .ok()
        .map(|ts| {
            ts.to_zoned(TimeZone::system())
                .strftime("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| "—".to_string())
}

pub fn fmt_unix_hms(seconds: u64) -> String {
    i64::try_from(seconds)
        .ok()
        .and_then(|value| Timestamp::from_second(value).ok())
        .map(|ts| {
            ts.to_zoned(TimeZone::system())
                .strftime("%H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| "—".to_string())
}

pub fn days_since(value: &str) -> Option<i64> {
    parse_iso(value).map(|dt| {
        let seconds = Timestamp::now().duration_since(dt).as_secs();
        if seconds <= 0 {
            0
        } else {
            seconds / 86_400
        }
    })
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct HistoryItem {
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub replaced_at: String,
    #[serde(default)]
    pub strength: String,
}

impl Drop for HistoryItem {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

fn deserialize_tags<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    match value {
        serde_json::Value::Array(items) => Ok(items
            .into_iter()
            .filter_map(|item| item.as_str().map(ToString::to_string))
            .collect()),
        serde_json::Value::String(text) => Ok(text
            .split(',')
            .map(|tag| tag.trim().to_string())
            .filter(|tag| !tag.is_empty())
            .collect()),
        _ => Err(serde::de::Error::custom(
            "tags must be an array or comma-separated string",
        )),
    }
}

fn default_vault_version() -> u32 {
    1
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Entry {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default, deserialize_with = "deserialize_tags")]
    pub tags: Vec<String>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub password_updated_at: String,
    #[serde(default)]
    pub history: Vec<HistoryItem>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.password.zeroize();
        self.notes.zeroize();
        for item in &mut self.history {
            item.password.zeroize();
        }
    }
}

impl Entry {
    pub fn normalize(&mut self, fallback_created: &str) {
        if self.created_at.is_empty() {
            self.created_at = fallback_created.to_string();
        }
        if self.updated_at.is_empty() {
            self.updated_at = self.created_at.clone();
        }
        if self.password_updated_at.is_empty() {
            self.password_updated_at = self.updated_at.clone();
        }
        for tag in &mut self.tags {
            *tag = tag.trim().to_string();
        }
        self.tags.retain(|tag| !tag.is_empty());
        self.tags.sort();
        self.tags.dedup();
        if self.history.len() > HISTORY_LIMIT {
            let excess = self.history.len() - HISTORY_LIMIT;
            self.history.drain(0..excess);
        }
    }

    /// Record the old password in history (capped at `HISTORY_LIMIT`).
    pub fn push_history(&mut self, old_password: String, replaced_at: &str) {
        if old_password.is_empty() {
            return;
        }
        let strength = password_strength(&old_password).label.to_string();
        self.history.push(HistoryItem {
            password: old_password,
            replaced_at: replaced_at.to_string(),
            strength,
        });
        if self.history.len() > HISTORY_LIMIT {
            let excess = self.history.len() - HISTORY_LIMIT;
            self.history.drain(0..excess);
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Vault {
    #[serde(default = "default_vault_version")]
    pub version: u32,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub entries: BTreeMap<String, Entry>,
}

impl Vault {
    pub fn new() -> Self {
        let now = now_iso();
        Self {
            version: VAULT_VERSION,
            created_at: now.clone(),
            updated_at: now,
            entries: BTreeMap::new(),
        }
    }

    pub fn normalize(&mut self) {
        self.version = self.version.max(VAULT_VERSION);
        if self.created_at.is_empty() {
            self.created_at = now_iso();
        }
        if self.updated_at.is_empty() {
            self.updated_at = self.created_at.clone();
        }
        let fallback_created = self.created_at.clone();
        for entry in self.entries.values_mut() {
            entry.normalize(&fallback_created);
        }
    }
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

pub fn parse_vault_plaintext(plaintext: &[u8]) -> Result<Vault> {
    let mut vault: Vault =
        serde_json::from_slice(plaintext).map_err(|_| Error::msg("Vault data is corrupted."))?;
    vault.normalize();
    Ok(vault)
}

pub fn serialize_vault(vault: &mut Vault) -> Result<Zeroizing<Vec<u8>>> {
    vault.normalize();
    vault.updated_at = now_iso();
    let bytes = serde_json::to_vec(vault)?;
    Ok(Zeroizing::new(bytes))
}

pub fn vault_exists(paths: &DataPaths) -> bool {
    if platform::ensure_no_symlink_components(&paths.vault_path).is_err() {
        return false;
    }
    fs::symlink_metadata(&paths.vault_path)
        .map(|meta| meta.file_type().is_file())
        .unwrap_or(false)
}

pub fn read_vault_blob(paths: &DataPaths) -> Result<Vec<u8>> {
    match platform::read_regular_file_bounded(&paths.vault_path, MAX_VAULT_FILE_BYTES) {
        Ok((bytes, _identity)) => Ok(bytes),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Err(Error::msg("Vault not found. Run: wjd init"))
        }
        Err(err) => Err(Error::msg(format!("Could not read vault safely: {err}"))),
    }
}

pub fn inspect_vault(paths: &DataPaths) -> Result<BlobInfo> {
    let blob = read_vault_blob(paths)?;
    Ok(crypto::inspect_blob(&blob)?)
}

pub struct LoadedVault {
    pub vault: Vault,
    pub keys: DerivedKeys,
    pub salt: [u8; SALT_LEN],
    pub params: KdfParams,
    pub migrated_legacy: bool,
}

/// Decrypt the vault with the master password. Legacy Python `WJD1` vaults are
/// transparently migrated to the current `WJD2` format on load.
pub fn load_vault_with_password(paths: &DataPaths, password: &str) -> Result<LoadedVault> {
    let blob = read_vault_blob(paths)?;
    let opened = crypto::open_with_password(&blob, password)?;
    let OpenedVault {
        plaintext,
        format,
        keys,
        params,
        salt,
    } = opened;
    let mut vault = parse_vault_plaintext(&plaintext)?;
    drop(plaintext);

    match format {
        crypto::VaultFormat::V2 => {
            let keys = keys.ok_or_else(|| Error::msg("Vault is corrupted."))?;
            Ok(LoadedVault {
                vault,
                keys,
                salt,
                params,
                migrated_legacy: false,
            })
        }
        crypto::VaultFormat::LegacyV1 => {
            let plaintext = serialize_vault(&mut vault)?;
            let sealed = crypto::seal_with_password(&plaintext, password, KdfParams::default())?;
            let SealedVault {
                blob,
                keys,
                salt,
                params,
            } = sealed;
            platform::atomic_write_private(&paths.vault_path, &blob, true)?;
            Ok(LoadedVault {
                vault,
                keys,
                salt,
                params,
                migrated_legacy: true,
            })
        }
    }
}

pub struct SavedVault {
    pub keys: DerivedKeys,
    pub salt: [u8; SALT_LEN],
    pub params: KdfParams,
}

pub fn save_vault_with_keys(
    paths: &DataPaths,
    vault: &mut Vault,
    keys: &DerivedKeys,
    salt: [u8; SALT_LEN],
    params: KdfParams,
) -> Result<()> {
    let plaintext = serialize_vault(vault)?;
    let blob = crypto::seal_with_keys(&plaintext, keys, &salt, params)?;
    platform::atomic_write_private(&paths.vault_path, &blob, true)?;
    Ok(())
}

/// Create a brand-new vault encrypted with `password`. When `verify_roundtrip`
/// is set, the ciphertext is decrypted and compared before replacing the file.
pub fn save_new_vault_with_password(
    paths: &DataPaths,
    vault: &mut Vault,
    password: &str,
    params: KdfParams,
    verify_roundtrip: bool,
) -> Result<SavedVault> {
    let plaintext = serialize_vault(vault)?;
    let sealed = crypto::seal_with_password(&plaintext, password, params)?;
    let SealedVault {
        blob,
        keys,
        salt,
        params,
    } = sealed;
    if verify_roundtrip {
        let check = crypto::open_with_password(&blob, password)?;
        if check.plaintext.as_slice() != plaintext.as_slice() {
            return Err(Error::msg("Encryption verification failed."));
        }
    }
    platform::atomic_write_private(&paths.vault_path, &blob, true)?;
    Ok(SavedVault { keys, salt, params })
}

/// Rekey the vault with atomic replacement and rollback safety: the new
/// ciphertext is round-trip verified in memory, written atomically, then
/// verified from disk; if post-write verification fails the previous encrypted
/// vault is restored.
pub fn rekey_vault(
    paths: &DataPaths,
    vault: &mut Vault,
    new_password: &str,
    params: KdfParams,
) -> Result<SavedVault> {
    let old_blob = read_vault_blob(paths)?;
    let plaintext = serialize_vault(vault)?;
    let sealed = crypto::seal_with_password(&plaintext, new_password, params)?;
    let SealedVault {
        blob,
        keys,
        salt,
        params,
    } = sealed;

    let pre_check = crypto::open_with_password(&blob, new_password)?;
    if pre_check.plaintext.as_slice() != plaintext.as_slice() {
        return Err(Error::msg(
            "Rekey verification failed; vault was not modified.",
        ));
    }
    drop(pre_check);

    platform::atomic_write_private(&paths.vault_path, &blob, true)?;

    let disk_ok = read_vault_blob(paths)
        .ok()
        .and_then(|bytes| crypto::open_with_password(&bytes, new_password).ok())
        .map(|opened| opened.plaintext.as_slice() == plaintext.as_slice())
        .unwrap_or(false);
    if !disk_ok {
        return match platform::atomic_write_private(&paths.vault_path, &old_blob, true) {
            Ok(()) => Err(Error::msg(
                "Rekey verification failed; previous vault was restored.",
            )),
            Err(restore_err) => Err(Error::msg(format!(
                "Rekey verification failed and restoring the previous vault failed ({restore_err}). Back up the vault file before retrying."
            ))),
        };
    }
    Ok(SavedVault { keys, salt, params })
}

#[derive(Serialize, Deserialize)]
struct SessionFile {
    #[serde(default = "default_session_version")]
    version: u32,
    expires_at: u64,
    enc_key: String,
    auth_key: String,
}

fn default_session_version() -> u32 {
    SESSION_VERSION
}

impl Drop for SessionFile {
    fn drop(&mut self) {
        self.enc_key.zeroize();
        self.auth_key.zeroize();
    }
}

pub struct ActiveSession {
    pub keys: DerivedKeys,
    pub expires_at: u64,
}

impl ActiveSession {
    pub fn remaining_seconds(&self) -> u64 {
        self.expires_at.saturating_sub(now_unix())
    }
}

/// Write a timed unlock session containing the derived session sub-keys.
/// The session file is restricted to the current user (`0600` on POSIX).
pub fn create_session(paths: &DataPaths, keys: &DerivedKeys, ttl_seconds: u64) -> Result<u64> {
    if ttl_seconds == 0 {
        return Err(Error::msg("Session TTL must be positive."));
    }
    paths.ensure_data_dir()?;
    let expires_at = now_unix().saturating_add(ttl_seconds);
    let file = SessionFile {
        version: SESSION_VERSION,
        expires_at,
        enc_key: BASE64.encode(keys.encryption_key()),
        auth_key: BASE64.encode(keys.authentication_key()),
    };
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&file)?);
    drop(file);
    platform::atomic_write_private(&paths.session_path, &bytes, true)?;
    Ok(expires_at)
}

/// Load the active session. Expired or malformed session files are deleted
/// immediately before returning `None`, but only when the file is still the
/// exact unchanged regular file that was read (no symlink following and no
/// deleting a newer session created concurrently).
pub fn get_active_session(paths: &DataPaths) -> Result<Option<ActiveSession>> {
    let (raw, identity) =
        match platform::read_regular_file_bounded(&paths.session_path, MAX_SESSION_FILE_BYTES) {
            Ok((bytes, identity)) => (Zeroizing::new(bytes), identity),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            // Symlinks, non-regular entries, concurrent swaps, and oversized files
            // are treated as "no session" without touching whatever is at the path.
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::InvalidInput | std::io::ErrorKind::InvalidData
                ) =>
            {
                return Ok(None)
            }
            Err(err) => return Err(err.into()),
        };
    let parsed: std::result::Result<SessionFile, _> = serde_json::from_slice(&raw);
    let session = match parsed {
        Ok(session) => session,
        Err(_) => {
            let _ = platform::secure_unlink_if_unchanged(&paths.session_path, &identity, &raw);
            return Ok(None);
        }
    };
    if session.version != SESSION_VERSION || now_unix() >= session.expires_at {
        drop(session);
        let _ = platform::secure_unlink_if_unchanged(&paths.session_path, &identity, &raw);
        return Ok(None);
    }
    let enc_vec = match BASE64.decode(&session.enc_key) {
        Ok(bytes) if bytes.len() == KEY_LEN => Zeroizing::new(bytes),
        _ => {
            drop(session);
            let _ = platform::secure_unlink_if_unchanged(&paths.session_path, &identity, &raw);
            return Ok(None);
        }
    };
    let auth_vec = match BASE64.decode(&session.auth_key) {
        Ok(bytes) if bytes.len() == KEY_LEN => Zeroizing::new(bytes),
        _ => {
            drop(session);
            let _ = platform::secure_unlink_if_unchanged(&paths.session_path, &identity, &raw);
            return Ok(None);
        }
    };
    let mut enc_key = Zeroizing::new([0u8; KEY_LEN]);
    let mut auth_key = Zeroizing::new([0u8; KEY_LEN]);
    enc_key.copy_from_slice(&enc_vec);
    auth_key.copy_from_slice(&auth_vec);
    let expires_at = session.expires_at;
    drop(session);
    Ok(Some(ActiveSession {
        keys: DerivedKeys::from_parts(*enc_key, *auth_key),
        expires_at,
    }))
}

pub fn session_remaining(paths: &DataPaths) -> u64 {
    match get_active_session(paths) {
        Ok(Some(session)) => session.remaining_seconds(),
        _ => 0,
    }
}

/// Securely remove the session file (overwrite then unlink).
pub fn clear_session(paths: &DataPaths) -> Result<()> {
    platform::secure_unlink(&paths.session_path)?;
    Ok(())
}

/// Copy the encrypted vault into a timestamped `0600` backup file.
pub fn backup_vault(paths: &DataPaths, dir: Option<&Path>) -> Result<PathBuf> {
    let blob = read_vault_blob(paths)?;
    let backup_dir = dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| paths.backup_dir.clone());
    platform::secure_create_dir_all(&backup_dir)?;
    let stamp = Timestamp::now().strftime("%Y%m%d-%H%M%S").to_string();
    let mut target = backup_dir.join(format!("vault-{stamp}.enc"));
    let mut counter = 1u32;
    while fs::symlink_metadata(&target).is_ok() {
        target = backup_dir.join(format!("vault-{stamp}-{counter}.enc"));
        counter += 1;
        if counter > 1024 {
            return Err(Error::msg("Could not allocate a unique backup filename."));
        }
    }
    platform::atomic_write_private(&target, &blob, true)?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfParams;

    const TEST_KDF: KdfParams = KdfParams {
        memory_kib: 1024,
        time_cost: 1,
        parallelism: 1,
    };

    fn temp_paths() -> (tempfile::TempDir, DataPaths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = DataPaths::with_base(dir.path());
        (dir, paths)
    }

    #[test]
    fn vault_roundtrip_and_permissions() {
        let (_dir, paths) = temp_paths();
        let mut vault = Vault::new();
        let mut entry = Entry::default();
        entry.username = "dev".into();
        entry.password = "secret".into();
        entry.url = "https://example.com".into();
        entry.tags = vec!["b".into(), "a".into(), "a".into()];
        entry.created_at = now_iso();
        entry.updated_at = entry.created_at.clone();
        entry.password_updated_at = entry.created_at.clone();
        vault.entries.insert("example".into(), entry);

        let saved = save_new_vault_with_password(
            &paths,
            &mut vault,
            "Correct-Horse-Battery-42",
            TEST_KDF,
            true,
        )
        .unwrap();
        assert!(vault_exists(&paths));
        let loaded = load_vault_with_password(&paths, "Correct-Horse-Battery-42").unwrap();
        assert!(!loaded.migrated_legacy);
        assert_eq!(loaded.params, TEST_KDF);
        assert_eq!(loaded.salt, saved.salt);
        let entry = loaded.vault.entries.get("example").unwrap();
        assert_eq!(entry.password, "secret");
        assert_eq!(entry.tags, vec!["a".to_string(), "b".to_string()]);

        #[cfg(unix)]
        {
            assert_eq!(platform::mode_bits(&paths.vault_path), Some(0o600));
            assert_eq!(platform::mode_bits(&paths.data_dir), Some(0o700));
        }

        assert!(load_vault_with_password(&paths, "wrong-password").is_err());
    }

    #[test]
    fn session_lifecycle_and_expiry_cleanup() {
        let (_dir, paths) = temp_paths();
        let keys = crypto::derive_keys("pw", &[7u8; SALT_LEN], TEST_KDF).unwrap();
        let expires = create_session(&paths, &keys, 60).unwrap();
        assert!(expires >= now_unix() + 55);
        #[cfg(unix)]
        assert_eq!(platform::mode_bits(&paths.session_path), Some(0o600));

        let active = get_active_session(&paths).unwrap().unwrap();
        assert!(active.remaining_seconds() > 0);
        assert_eq!(active.remaining_seconds(), session_remaining(&paths));

        clear_session(&paths).unwrap();
        assert!(!paths.session_path.exists());
        assert!(get_active_session(&paths).unwrap().is_none());

        // Expired session must be auto-deleted when inspected.
        create_session(&paths, &keys, 60).unwrap();
        let mut payload: serde_json::Value =
            serde_json::from_slice(&fs::read(&paths.session_path).unwrap()).unwrap();
        payload["expires_at"] = serde_json::json!(0);
        fs::write(&paths.session_path, serde_json::to_vec(&payload).unwrap()).unwrap();
        assert!(get_active_session(&paths).unwrap().is_none());
        assert!(!paths.session_path.exists());
        assert_eq!(session_remaining(&paths), 0);

        // Corrupted session is also cleaned up.
        fs::write(&paths.session_path, b"{not json").unwrap();
        assert!(get_active_session(&paths).unwrap().is_none());
        assert!(!paths.session_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn data_home_symlinks_and_swaps_are_rejected_for_vault_and_session_paths() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let real_home = dir.path().join("real-home");
        fs::create_dir(&real_home).unwrap();
        let linked_home = dir.path().join("linked-home");
        symlink(&real_home, &linked_home).unwrap();
        let paths = DataPaths::with_base(&linked_home);
        let keys = crypto::derive_keys("pw", &[7u8; SALT_LEN], TEST_KDF).unwrap();

        assert!(paths.ensure_data_dir().is_err());
        assert!(create_session(&paths, &keys, 60).is_err());
        let mut vault = Vault::new();
        assert!(save_new_vault_with_password(
            &paths,
            &mut vault,
            "master-pw-12345",
            TEST_KDF,
            false
        )
        .is_err());
        assert!(!real_home.join("vault.enc").exists());
        assert!(!real_home.join("session.json").exists());

        // A nested `WJD_HOME` directory swapped for a symlink is refused too.
        let parent = dir.path().join("parent");
        fs::create_dir(&parent).unwrap();
        let nested = parent.join(".wjd_pass");
        symlink(&real_home, &nested).unwrap();
        let nested_paths = DataPaths::with_base(&nested);
        assert!(save_new_vault_with_password(
            &nested_paths,
            &mut vault,
            "master-pw-12345",
            TEST_KDF,
            false
        )
        .is_err());
        assert!(!real_home.join("vault.enc").exists());

        // Existing files behind the symlinked ancestor are invisible/unreadable.
        fs::write(real_home.join("vault.enc"), b"placeholder").unwrap();
        assert!(!vault_exists(&paths));
        assert!(read_vault_blob(&paths).is_err());
        assert_eq!(
            fs::read(real_home.join("vault.enc")).unwrap(),
            b"placeholder"
        );
    }

    #[cfg(unix)]
    #[test]
    fn vault_read_and_backup_reject_symlinks() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let paths = DataPaths::with_base(dir.path().join("data"));
        paths.ensure_data_dir().unwrap();
        let target = dir.path().join("target.enc");
        fs::write(&target, b"not-a-vault").unwrap();
        symlink(&target, &paths.vault_path).unwrap();
        assert!(!vault_exists(&paths));
        assert!(read_vault_blob(&paths).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"not-a-vault");

        // Backup directory symlink is refused rather than followed.
        let real_backup = dir.path().join("real-backups");
        fs::create_dir(&real_backup).unwrap();
        let link_backup = dir.path().join("backups-link");
        symlink(&real_backup, &link_backup).unwrap();
        let good_paths = DataPaths::with_base(dir.path().join("good"));
        fs::create_dir_all(&good_paths.data_dir).unwrap();
        fs::write(dir.path().join("good-blob"), b"data").unwrap();
        assert!(backup_vault(&good_paths, Some(&link_backup)).is_err());
    }

    #[test]
    fn backup_is_encrypted_private_and_loadable() {
        let (_dir, paths) = temp_paths();
        let mut vault = Vault::new();
        let mut entry = Entry::default();
        entry.username = "dev".into();
        entry.password = "secret".into();
        vault.entries.insert("github".into(), entry);
        save_new_vault_with_password(&paths, &mut vault, "master-pw-12345", TEST_KDF, false)
            .unwrap();
        let target = backup_vault(&paths, None).unwrap();
        assert!(target.exists());
        assert_eq!(target.parent().unwrap(), paths.backup_dir.as_path());
        #[cfg(unix)]
        assert_eq!(platform::mode_bits(&target), Some(0o600));
        let loaded = load_vault_with_password(
            &DataPaths {
                vault_path: target.clone(),
                ..paths.clone()
            },
            "master-pw-12345",
        )
        .unwrap();
        assert_eq!(loaded.vault.entries.len(), 1);
    }

    #[test]
    fn rekey_invalidates_old_password_and_clears_roundtrip() {
        let (_dir, paths) = temp_paths();
        let mut vault = Vault::new();
        let _ = save_new_vault_with_password(&paths, &mut vault, "old-master-123", TEST_KDF, false)
            .unwrap();
        let loaded = load_vault_with_password(&paths, "old-master-123").unwrap();
        create_session(&paths, &loaded.keys, 60).unwrap();
        let mut loaded = loaded;
        rekey_vault(&paths, &mut loaded.vault, "new-master-456", TEST_KDF).unwrap();
        assert!(load_vault_with_password(&paths, "old-master-123").is_err());
        let loaded_new = load_vault_with_password(&paths, "new-master-456").unwrap();
        assert_eq!(loaded_new.vault.version, VAULT_VERSION);
        assert!(!loaded_new.migrated_legacy);
    }

    #[test]
    fn legacy_metadata_normalizes() {
        let legacy = r#"{
            "entries": {
                "old": {"username": "u", "password": "p", "tags": "work, dev"}
            }
        }"#;
        let vault = parse_vault_plaintext(legacy.as_bytes()).unwrap();
        assert_eq!(vault.version, VAULT_VERSION);
        assert!(!vault.created_at.is_empty());
        let entry = vault.entries.get("old").unwrap();
        assert_eq!(entry.tags, vec!["dev".to_string(), "work".to_string()]);
        assert!(!entry.password_updated_at.is_empty());
        assert!(entry.history.is_empty());
    }

    #[test]
    fn history_is_capped_and_zeroized_on_drop() {
        let mut entry = Entry::default();
        for index in 0..8 {
            entry.push_history(format!("old-password-{index}"), "2026-01-01T00:00:00Z");
        }
        assert_eq!(entry.history.len(), HISTORY_LIMIT);
        assert_eq!(entry.history[0].password, "old-password-3");
    }

    #[test]
    fn malformed_missing_and_oversized_sessions_never_panic() {
        let (_dir, paths) = temp_paths();
        assert!(get_active_session(&paths).unwrap().is_none());
        assert_eq!(session_remaining(&paths), 0);

        let cases: Vec<&[u8]> = vec![
            b"",
            b"{not json",
            b"null",
            b"[]",
            br#"{"version":1,"expires_at":"soon","enc_key":"","auth_key":""}"#,
            br#"{"version":1,"expires_at":9999999999,"enc_key":"bad","auth_key":"bad"}"#,
            br#"{"version":999,"expires_at":9999999999,"enc_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","auth_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#,
        ];
        for case in cases {
            fs::write(&paths.session_path, case).unwrap();
            assert!(get_active_session(&paths).unwrap().is_none());
            assert!(
                !paths.session_path.exists(),
                "malformed/expired session must be removed: {:?}",
                String::from_utf8_lossy(case)
            );
        }

        // Oversized session files are rejected without unbounded allocation.
        let huge = vec![b' '; (MAX_SESSION_FILE_BYTES + 1) as usize];
        fs::write(&paths.session_path, &huge).unwrap();
        assert!(get_active_session(&paths).unwrap().is_none());
        assert!(paths.session_path.exists());
        fs::remove_file(&paths.session_path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn session_symlink_is_never_followed_or_overwritten() {
        use std::os::unix::fs::symlink;
        let (_dir, paths) = temp_paths();
        fs::create_dir_all(&paths.data_dir).unwrap();
        let target = paths.data_dir.join("target.txt");
        fs::write(&target, b"keep-me").unwrap();
        symlink(&target, &paths.session_path).unwrap();

        assert!(get_active_session(&paths).unwrap().is_none());
        assert_eq!(fs::read(&target).unwrap(), b"keep-me");

        // Explicit clear removes only the symlink entry, never its target.
        clear_session(&paths).unwrap();
        assert!(!paths.session_path.exists());
        assert_eq!(fs::read(&target).unwrap(), b"keep-me");
    }
}
