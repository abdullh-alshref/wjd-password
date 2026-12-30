//! Cryptographic primitives for `wjd password`.
//!
//! Vault format v2 (`WJD2`) layout:
//!
//! ```text
//! magic(4) = "WJD2"
//! kdf_id(1) = 1 (Argon2id)
//! reserved(1) = 0
//! salt_len(1) = 16
//! nonce_len(1) = 12
//! memory_kib(4 LE) | time_cost(4 LE) | parallelism(4 LE)
//! key_id(8) = HMAC-SHA256(auth_key, "wjd-password/v2/key-id")[..8]
//! salt(16) | nonce(12)
//! AES-256-GCM ciphertext+tag (AAD = the complete 56-byte header)
//! ```
//!
//! Legacy Python v1 vaults (`WJD1`: magic | salt | nonce | ciphertext) can
//! still be opened with the master password and are transparently migrated to
//! v2 on load.

use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const MAGIC_V1: &[u8; 4] = b"WJD1";
pub const MAGIC_V2: &[u8; 4] = b"WJD2";
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;
pub const KEY_ID_LEN: usize = 8;
pub const HEADER_V2_LEN: usize = 56;
const GCM_TAG_LEN: usize = 16;
const KDF_ID_ARGON2ID: u8 = 1;

const INFO_ENCRYPTION: &[u8] = b"wjd-password/v2/encryption";
const INFO_AUTHENTICATION: &[u8] = b"wjd-password/v2/authentication";
const INFO_KEY_ID: &[u8] = b"wjd-password/v2/key-id";
const LEGACY_HKDF_INFO: &[u8] = b"wjd-password-vault-v1";

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub time_cost: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: 65_536,
            time_cost: 3,
            parallelism: 2,
        }
    }
}

impl KdfParams {
    pub const fn new(memory_kib: u32, time_cost: u32, parallelism: u32) -> Self {
        Self {
            memory_kib,
            time_cost,
            parallelism,
        }
    }

    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.parallelism == 0 || self.parallelism > 16 {
            return Err(CryptoError::InvalidParams(
                "parallelism must be between 1 and 16".to_string(),
            ));
        }
        if self.time_cost == 0 || self.time_cost > 64 {
            return Err(CryptoError::InvalidParams(
                "time cost must be between 1 and 64".to_string(),
            ));
        }
        if self.memory_kib < 8 * self.parallelism || self.memory_kib > 4 * 1024 * 1024 {
            return Err(CryptoError::InvalidParams(
                "memory cost is outside the supported range".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    InvalidFormat(&'static str),
    AuthenticationFailed,
    EmptyPassword,
    InvalidParams(String),
    Kdf(String),
    EncryptionFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat(reason) => write!(f, "Invalid vault format: {reason}"),
            Self::AuthenticationFailed => {
                write!(f, "Invalid master password or vault was tampered with.")
            }
            Self::EmptyPassword => write!(f, "Master password cannot be empty."),
            Self::InvalidParams(reason) => write!(f, "Invalid KDF parameters: {reason}"),
            Self::Kdf(reason) => write!(f, "Key derivation failed: {reason}"),
            Self::EncryptionFailed => write!(f, "Encryption failed."),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Separate sub-keys derived from the master password via HKDF-SHA256.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DerivedKeys {
    enc_key: [u8; KEY_LEN],
    auth_key: [u8; KEY_LEN],
}

impl fmt::Debug for DerivedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedKeys(<redacted>)")
    }
}

impl DerivedKeys {
    pub fn from_parts(enc_key: [u8; KEY_LEN], auth_key: [u8; KEY_LEN]) -> Self {
        Self { enc_key, auth_key }
    }

    pub fn encryption_key(&self) -> &[u8; KEY_LEN] {
        &self.enc_key
    }

    pub fn authentication_key(&self) -> &[u8; KEY_LEN] {
        &self.auth_key
    }

    /// Keyed identifier stored in the vault header and verified before
    /// decrypting or reusing a cached session.
    pub fn key_id(&self) -> [u8; KEY_ID_LEN] {
        key_id_from_auth_key(&self.auth_key)
    }
}

fn key_id_from_auth_key(auth_key: &[u8; KEY_LEN]) -> [u8; KEY_ID_LEN] {
    // HMAC-SHA256 accepts keys of every length; handle the error branch without
    // panicking so a hypothetical failure can never abort the process.
    let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(auth_key) else {
        return [0u8; KEY_ID_LEN];
    };
    mac.update(INFO_KEY_ID);
    let digest = mac.finalize().into_bytes();
    let mut key_id = [0u8; KEY_ID_LEN];
    key_id.copy_from_slice(&digest[..KEY_ID_LEN]);
    key_id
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

/// Derive the encryption and authentication sub-keys from a master password.
/// Argon2id output is immediately wrapped in `Zeroizing`; HKDF-SHA256 then
/// separates the encryption key from the authentication/key-id sub-key.
pub fn derive_keys(
    password: &str,
    salt: &[u8],
    params: KdfParams,
) -> Result<DerivedKeys, CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::EmptyPassword);
    }
    if salt.len() != SALT_LEN {
        return Err(CryptoError::InvalidFormat("invalid salt length"));
    }
    params.validate()?;

    let argon_params = Params::new(
        params.memory_kib,
        params.time_cost,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|err| CryptoError::InvalidParams(err.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut raw = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut raw[..])
        .map_err(|err| CryptoError::Kdf(err.to_string()))?;

    let hkdf = Hkdf::<Sha256>::new(Some(salt), &raw[..]);
    let mut enc_key = [0u8; KEY_LEN];
    let mut auth_key = [0u8; KEY_LEN];
    hkdf.expand(INFO_ENCRYPTION, &mut enc_key)
        .map_err(|_| CryptoError::Kdf("HKDF expansion failed".to_string()))?;
    hkdf.expand(INFO_AUTHENTICATION, &mut auth_key)
        .map_err(|_| CryptoError::Kdf("HKDF expansion failed".to_string()))?;
    Ok(DerivedKeys { enc_key, auth_key })
}

fn derive_legacy_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::EmptyPassword);
    }
    if salt.len() != SALT_LEN {
        return Err(CryptoError::InvalidFormat("invalid salt length"));
    }
    let defaults = KdfParams::default();
    let argon_params = Params::new(
        defaults.memory_kib,
        defaults.time_cost,
        defaults.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|err| CryptoError::InvalidParams(err.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut raw = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut raw[..])
        .map_err(|err| CryptoError::Kdf(err.to_string()))?;
    let hkdf = Hkdf::<Sha256>::new(None, &raw[..]);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(LEGACY_HKDF_INFO, &mut key[..])
        .map_err(|_| CryptoError::Kdf("HKDF expansion failed".to_string()))?;
    Ok(key)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultFormat {
    V2,
    LegacyV1,
}

impl VaultFormat {
    pub fn label(self) -> &'static str {
        match self {
            Self::V2 => "WJD2",
            Self::LegacyV1 => "WJD1 (legacy)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultHeader {
    pub format: VaultFormat,
    pub params: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub key_id: Option<[u8; KEY_ID_LEN]>,
}

struct ParsedVault<'a> {
    header: VaultHeader,
    aad: &'a [u8],
    ciphertext: &'a [u8],
}

fn parse_blob(blob: &[u8]) -> Result<ParsedVault<'_>, CryptoError> {
    if blob.len() < 4 {
        return Err(CryptoError::InvalidFormat("file is too short"));
    }
    if &blob[..4] == MAGIC_V2 {
        if blob.len() < HEADER_V2_LEN + GCM_TAG_LEN {
            return Err(CryptoError::InvalidFormat("truncated vault header"));
        }
        if blob[4] != KDF_ID_ARGON2ID {
            return Err(CryptoError::InvalidFormat(
                "unsupported key derivation function",
            ));
        }
        if blob[5] != 0 {
            return Err(CryptoError::InvalidFormat("unsupported vault flags"));
        }
        if blob[6] as usize != SALT_LEN || blob[7] as usize != NONCE_LEN {
            return Err(CryptoError::InvalidFormat("unexpected salt or nonce size"));
        }
        let params = KdfParams {
            memory_kib: u32::from_le_bytes([blob[8], blob[9], blob[10], blob[11]]),
            time_cost: u32::from_le_bytes([blob[12], blob[13], blob[14], blob[15]]),
            parallelism: u32::from_le_bytes([blob[16], blob[17], blob[18], blob[19]]),
        };
        params.validate()?;
        let mut key_id = [0u8; KEY_ID_LEN];
        key_id.copy_from_slice(&blob[20..28]);
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&blob[28..44]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&blob[44..56]);
        Ok(ParsedVault {
            header: VaultHeader {
                format: VaultFormat::V2,
                params,
                salt,
                nonce,
                key_id: Some(key_id),
            },
            aad: &blob[..HEADER_V2_LEN],
            ciphertext: &blob[HEADER_V2_LEN..],
        })
    } else if &blob[..4] == MAGIC_V1 {
        if blob.len() < 4 + SALT_LEN + NONCE_LEN + GCM_TAG_LEN {
            return Err(CryptoError::InvalidFormat("truncated legacy vault"));
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&blob[4..4 + SALT_LEN]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&blob[4 + SALT_LEN..4 + SALT_LEN + NONCE_LEN]);
        Ok(ParsedVault {
            header: VaultHeader {
                format: VaultFormat::LegacyV1,
                params: KdfParams::default(),
                salt,
                nonce,
                key_id: None,
            },
            aad: &blob[..4],
            ciphertext: &blob[4 + SALT_LEN + NONCE_LEN..],
        })
    } else {
        Err(CryptoError::InvalidFormat("unrecognized vault magic"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobInfo {
    pub format: VaultFormat,
    pub params: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub key_id: Option<[u8; KEY_ID_LEN]>,
    pub header_len: usize,
}

/// Inspect the unencrypted header metadata without needing the password.
pub fn inspect_blob(blob: &[u8]) -> Result<BlobInfo, CryptoError> {
    let parsed = parse_blob(blob)?;
    let header_len = match parsed.header.format {
        VaultFormat::V2 => HEADER_V2_LEN,
        VaultFormat::LegacyV1 => 4 + SALT_LEN + NONCE_LEN,
    };
    Ok(BlobInfo {
        format: parsed.header.format,
        params: parsed.header.params,
        salt: parsed.header.salt,
        key_id: parsed.header.key_id,
        header_len,
    })
}

fn build_header_v2(
    params: KdfParams,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    key_id: &[u8; KEY_ID_LEN],
) -> [u8; HEADER_V2_LEN] {
    let mut header = [0u8; HEADER_V2_LEN];
    header[0..4].copy_from_slice(MAGIC_V2);
    header[4] = KDF_ID_ARGON2ID;
    header[5] = 0;
    header[6] = SALT_LEN as u8;
    header[7] = NONCE_LEN as u8;
    header[8..12].copy_from_slice(&params.memory_kib.to_le_bytes());
    header[12..16].copy_from_slice(&params.time_cost.to_le_bytes());
    header[16..20].copy_from_slice(&params.parallelism.to_le_bytes());
    header[20..28].copy_from_slice(key_id);
    header[28..44].copy_from_slice(salt);
    header[44..56].copy_from_slice(nonce);
    header
}

pub struct SealedVault {
    pub blob: Vec<u8>,
    pub keys: DerivedKeys,
    pub salt: [u8; SALT_LEN],
    pub params: KdfParams,
}

pub struct OpenedVault {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub format: VaultFormat,
    pub keys: Option<DerivedKeys>,
    pub params: KdfParams,
    pub salt: [u8; SALT_LEN],
}

impl fmt::Debug for OpenedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedVault")
            .field("plaintext_len", &self.plaintext.len())
            .field("format", &self.format)
            .field("has_keys", &self.keys.is_some())
            .field("params", &self.params)
            .field("salt", &"<redacted>")
            .finish()
    }
}

pub struct OpenedWithKeys {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub params: KdfParams,
    pub salt: [u8; SALT_LEN],
}

impl fmt::Debug for OpenedWithKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedWithKeys")
            .field("plaintext_len", &self.plaintext.len())
            .field("params", &self.params)
            .field("salt", &"<redacted>")
            .finish()
    }
}

fn decode_key_length(key: &[u8]) -> Result<&[u8; KEY_LEN], CryptoError> {
    key.try_into()
        .map_err(|_| CryptoError::InvalidFormat("invalid encryption key length"))
}

fn decrypt_parsed(
    key: &[u8; KEY_LEN],
    parsed: &ParsedVault<'_>,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| CryptoError::InvalidFormat("invalid encryption key length"))?;
    let nonce = Nonce::from_slice(&parsed.header.nonce);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: parsed.ciphertext,
                aad: parsed.aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plaintext))
}

fn verify_key_id(
    keys: &DerivedKeys,
    header_key_id: Option<[u8; KEY_ID_LEN]>,
) -> Result<(), CryptoError> {
    let expected = header_key_id.ok_or(CryptoError::InvalidFormat("missing key identifier"))?;
    let actual = keys.key_id();
    if constant_time_eq(&actual, &expected) {
        Ok(())
    } else {
        Err(CryptoError::AuthenticationFailed)
    }
}

/// Encrypt `plaintext` with a fresh random salt and the given master password.
pub fn seal_with_password(
    plaintext: &[u8],
    password: &str,
    params: KdfParams,
) -> Result<SealedVault, CryptoError> {
    params.validate()?;
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let keys = derive_keys(password, &salt, params)?;
    let blob = seal_with_keys(plaintext, &keys, &salt, params)?;
    Ok(SealedVault {
        blob,
        keys,
        salt,
        params,
    })
}

/// Encrypt `plaintext` with an existing key and salt, generating a fresh
/// random 96-bit nonce every time.
pub fn seal_with_keys(
    plaintext: &[u8],
    keys: &DerivedKeys,
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<Vec<u8>, CryptoError> {
    params.validate()?;
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let key_id = keys.key_id();
    let header = build_header_v2(params, salt, &nonce, &key_id);
    let cipher = Aes256Gcm::new_from_slice(&keys.enc_key)
        .map_err(|_| CryptoError::InvalidFormat("invalid encryption key length"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;
    let mut blob = Vec::with_capacity(header.len() + ciphertext.len());
    blob.extend_from_slice(&header);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// Decrypt a vault blob using the master password (supports WJD2 and legacy WJD1).
pub fn open_with_password(blob: &[u8], password: &str) -> Result<OpenedVault, CryptoError> {
    let parsed = parse_blob(blob)?;
    match parsed.header.format {
        VaultFormat::V2 => {
            let keys = derive_keys(password, &parsed.header.salt, parsed.header.params)?;
            verify_key_id(&keys, parsed.header.key_id)?;
            let key = decode_key_length(keys.encryption_key())?;
            let plaintext = decrypt_parsed(key, &parsed)?;
            Ok(OpenedVault {
                plaintext,
                format: VaultFormat::V2,
                params: parsed.header.params,
                salt: parsed.header.salt,
                keys: Some(keys),
            })
        }
        VaultFormat::LegacyV1 => {
            let legacy_key = derive_legacy_key(password, &parsed.header.salt)?;
            let key: &[u8; KEY_LEN] = &legacy_key;
            let plaintext = decrypt_parsed(key, &parsed)?;
            Ok(OpenedVault {
                plaintext,
                format: VaultFormat::LegacyV1,
                params: KdfParams::default(),
                salt: parsed.header.salt,
                keys: None,
            })
        }
    }
}

/// Decrypt a WJD2 vault using cached session sub-keys.
pub fn open_with_keys(blob: &[u8], keys: &DerivedKeys) -> Result<OpenedWithKeys, CryptoError> {
    let parsed = parse_blob(blob)?;
    if parsed.header.format != VaultFormat::V2 {
        return Err(CryptoError::InvalidFormat(
            "legacy vault requires master password unlock",
        ));
    }
    verify_key_id(keys, parsed.header.key_id)?;
    let key = decode_key_length(keys.encryption_key())?;
    let plaintext = decrypt_parsed(key, &parsed)?;
    Ok(OpenedWithKeys {
        plaintext,
        params: parsed.header.params,
        salt: parsed.header.salt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KDF: KdfParams = KdfParams {
        memory_kib: 1024,
        time_cost: 1,
        parallelism: 1,
    };

    fn test_salt() -> [u8; SALT_LEN] {
        [0x42u8; SALT_LEN]
    }

    fn legacy_encrypt(plaintext: &[u8], password: &str) -> Vec<u8> {
        let salt = test_salt();
        let key = derive_legacy_key(password, &salt).unwrap();
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let cipher = Aes256Gcm::new_from_slice(&key[..]).unwrap();
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: MAGIC_V1,
                },
            )
            .unwrap();
        let mut blob = Vec::new();
        blob.extend_from_slice(MAGIC_V1);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);
        blob
    }

    #[test]
    fn roundtrip_and_header_metadata() {
        let sealed = seal_with_password(b"secret payload", "master-password", TEST_KDF).unwrap();
        assert_eq!(&sealed.blob[..4], MAGIC_V2);
        let info = inspect_blob(&sealed.blob).unwrap();
        assert_eq!(info.format, VaultFormat::V2);
        assert_eq!(info.params, TEST_KDF);
        assert_eq!(info.salt, sealed.salt);
        assert_eq!(info.header_len, HEADER_V2_LEN);

        let opened = open_with_password(&sealed.blob, "master-password").unwrap();
        assert_eq!(opened.plaintext.as_slice(), b"secret payload");
        assert_eq!(opened.params, TEST_KDF);
        assert_eq!(opened.salt, sealed.salt);
        assert_eq!(opened.format, VaultFormat::V2);
        assert!(opened.keys.is_some());
    }

    #[test]
    fn key_separation_and_determinism() {
        let salt = test_salt();
        let keys_a = derive_keys("correct horse", &salt, TEST_KDF).unwrap();
        let keys_b = derive_keys("correct horse", &salt, TEST_KDF).unwrap();
        assert_eq!(keys_a.encryption_key(), keys_b.encryption_key());
        assert_eq!(keys_a.authentication_key(), keys_b.authentication_key());
        assert_ne!(keys_a.encryption_key(), keys_a.authentication_key());

        let other_salt = [0x24u8; SALT_LEN];
        let keys_c = derive_keys("correct horse", &other_salt, TEST_KDF).unwrap();
        assert_ne!(keys_a.encryption_key(), keys_c.encryption_key());
        assert_ne!(keys_a.key_id(), keys_c.key_id());

        let keys_d = derive_keys("wrong horse", &salt, TEST_KDF).unwrap();
        assert_ne!(keys_a.encryption_key(), keys_d.encryption_key());
    }

    #[test]
    fn wrong_password_rejected() {
        let sealed = seal_with_password(b"payload", "right-password", TEST_KDF).unwrap();
        let err = open_with_password(&sealed.blob, "wrong-password").unwrap_err();
        assert_eq!(err, CryptoError::AuthenticationFailed);
    }

    #[test]
    fn empty_password_and_invalid_params_rejected() {
        assert_eq!(
            derive_keys("", &test_salt(), TEST_KDF).unwrap_err(),
            CryptoError::EmptyPassword
        );
        let bad = KdfParams::new(8, 1, 2);
        assert!(matches!(
            derive_keys("pw", &test_salt(), bad),
            Err(CryptoError::InvalidParams(_))
        ));
        let bad_time = KdfParams::new(1024, 0, 1);
        assert!(matches!(
            seal_with_password(b"x", "pw", bad_time),
            Err(CryptoError::InvalidParams(_))
        ));
    }

    #[test]
    fn unique_random_nonces_and_salts() {
        let sealed_a = seal_with_password(b"payload", "pw", TEST_KDF).unwrap();
        let sealed_b = seal_with_password(b"payload", "pw", TEST_KDF).unwrap();
        assert_ne!(sealed_a.salt, sealed_b.salt);
        assert_ne!(sealed_a.blob, sealed_b.blob);

        let keys = derive_keys("pw", &test_salt(), TEST_KDF).unwrap();
        let blob_a = seal_with_keys(b"payload", &keys, &test_salt(), TEST_KDF).unwrap();
        let blob_b = seal_with_keys(b"payload", &keys, &test_salt(), TEST_KDF).unwrap();
        assert_ne!(&blob_a[44..56], &blob_b[44..56], "nonces must be unique");
        assert_ne!(blob_a, blob_b);
    }

    #[test]
    fn tamper_detection_covers_header_salt_nonce_and_ciphertext() {
        let sealed = seal_with_password(b"payload", "pw", TEST_KDF).unwrap();
        for index in [
            8usize,
            12,
            16,
            20,
            28,
            44,
            HEADER_V2_LEN,
            sealed.blob.len() - 1,
        ] {
            let mut tampered = sealed.blob.clone();
            tampered[index] ^= 0x01;
            let error = open_with_password(&tampered, "pw").unwrap_err();
            assert!(
                matches!(
                    error,
                    CryptoError::AuthenticationFailed | CryptoError::InvalidParams(_)
                ),
                "tampering byte {index} should fail closed, got {error:?}"
            );
        }
        assert!(matches!(
            open_with_password(&sealed.blob[..10], "pw"),
            Err(CryptoError::InvalidFormat(_))
        ));
        let mut wrong_magic = sealed.blob.clone();
        wrong_magic[0] = b'X';
        assert!(matches!(
            open_with_password(&wrong_magic, "pw"),
            Err(CryptoError::InvalidFormat(_))
        ));
    }

    #[test]
    fn keyed_decryption_and_mismatched_keys() {
        let sealed = seal_with_password(b"payload", "pw", TEST_KDF).unwrap();
        let opened = open_with_keys(&sealed.blob, &sealed.keys).unwrap();
        assert_eq!(opened.plaintext.as_slice(), b"payload");
        assert_eq!(opened.params, TEST_KDF);
        assert_eq!(opened.salt, sealed.salt);

        let other = derive_keys("other", &test_salt(), TEST_KDF).unwrap();
        assert_eq!(
            open_with_keys(&sealed.blob, &other).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    #[test]
    fn legacy_v1_vault_can_be_opened() {
        let blob = legacy_encrypt(b"legacy vault json", "pw");
        let info = inspect_blob(&blob).unwrap();
        assert_eq!(info.format, VaultFormat::LegacyV1);
        assert_eq!(info.params, KdfParams::default());

        let opened = open_with_password(&blob, "pw").unwrap();
        assert_eq!(opened.plaintext.as_slice(), b"legacy vault json");
        assert_eq!(opened.format, VaultFormat::LegacyV1);
        assert!(opened.keys.is_none());

        assert_eq!(
            open_with_password(&blob, "wrong").unwrap_err(),
            CryptoError::AuthenticationFailed
        );
        let mut tampered = blob;
        *tampered.last_mut().unwrap() ^= 0xff;
        assert_eq!(
            open_with_password(&tampered, "pw").unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }
}
