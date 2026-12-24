"""Cryptographic primitives for wjd password.

Vault format (v1, unchanged for backward compatibility):
    MAGIC (4 bytes) || salt (16 bytes) || nonce (12 bytes) || AES-256-GCM ciphertext
"""

from __future__ import annotations

import os

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"WJD1"
SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32

# Argon2id parameters (memory_cost is in KiB).
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536
ARGON2_PARALLELISM = 2
HKDF_INFO = b"wjd-password-vault-v1"


def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a 256-bit vault key from the master password and salt."""
    if len(salt) != SALT_LEN:
        raise ValueError("Invalid salt length")
    if not master_password:
        raise ValueError("Master password cannot be empty")
    raw = hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_PARALLELISM,
        hash_len=KEY_LEN,
        type=Type.ID,
    )
    raw_buffer = bytearray(raw)
    raw = b""
    try:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=KEY_LEN,
            salt=None,
            info=HKDF_INFO,
        )
        return hkdf.derive(bytes(raw_buffer))
    finally:
        # Best-effort zeroization of the intermediate Argon2 output.
        for index in range(len(raw_buffer)):
            raw_buffer[index] = 0


def encrypt_with_key(plaintext: bytes, key: bytes, salt: bytes) -> bytes:
    """Encrypt plaintext with an already-derived key."""
    if len(key) != KEY_LEN:
        raise ValueError("Invalid key length")
    if len(salt) != SALT_LEN:
        raise ValueError("Invalid salt length")
    nonce = os.urandom(NONCE_LEN)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, MAGIC)
    return MAGIC + salt + nonce + ciphertext


def decrypt_with_key(blob: bytes, key: bytes) -> bytes:
    """Decrypt a vault blob with an already-derived key."""
    if len(key) != KEY_LEN:
        raise ValueError("Invalid key length")
    if not blob.startswith(MAGIC):
        raise ValueError("Invalid vault format")
    offset = len(MAGIC)
    salt = blob[offset : offset + SALT_LEN]
    if len(salt) != SALT_LEN:
        raise ValueError("Invalid vault format")
    nonce = blob[offset + SALT_LEN : offset + SALT_LEN + NONCE_LEN]
    if len(nonce) != NONCE_LEN:
        raise ValueError("Invalid vault format")
    ciphertext = blob[offset + SALT_LEN + NONCE_LEN :]
    if not ciphertext:
        raise ValueError("Invalid vault format")
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, MAGIC)
    if len(blob) < len(MAGIC) + SALT_LEN:
        raise ValueError("Invalid vault format")
    return plaintext


def encrypt_vault(plaintext: bytes, master_password: str) -> bytes:
    """Encrypt vault plaintext with a master password (fresh random salt)."""
    salt = os.urandom(SALT_LEN)
    key = derive_key(master_password, salt)
    return encrypt_with_key(plaintext, key, salt)


def decrypt_vault(blob: bytes, master_password: str) -> bytes:
    """Decrypt a vault blob using the master password."""
    if not blob.startswith(MAGIC):
        raise ValueError("Invalid vault format")
    offset = len(MAGIC)
    salt = blob[offset : offset + SALT_LEN]
    if len(salt) != SALT_LEN:
        raise ValueError("Invalid vault format")
    key = derive_key(master_password, salt)
    return decrypt_with_key(blob, key)
