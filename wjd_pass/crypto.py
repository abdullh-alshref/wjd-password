import os
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"WJD1"
SALT_LEN = 16
NONCE_LEN = 12


def derive_key(master_password: str, salt: bytes) -> bytes:
    raw = hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=65536,
        parallelism=2,
        hash_len=32,
        type=Type.ID,
    )
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"wjd-password-vault-v1",
    )
    return hkdf.derive(raw)


def encrypt_with_key(plaintext: bytes, key: bytes, salt: bytes) -> bytes:
    if len(salt) != SALT_LEN:
        raise ValueError("Invalid salt length")
    nonce = os.urandom(NONCE_LEN)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, MAGIC)
    return MAGIC + salt + nonce + ciphertext


def decrypt_with_key(blob: bytes, key: bytes) -> bytes:
    if not blob.startswith(MAGIC):
        raise ValueError("Invalid vault format")
    offset = len(MAGIC)
    salt = blob[offset : offset + SALT_LEN]
    if len(salt) != SALT_LEN:
        raise ValueError("Invalid vault format")
    nonce = blob[offset + SALT_LEN : offset + SALT_LEN + NONCE_LEN]
    ciphertext = blob[offset + SALT_LEN + NONCE_LEN :]
    return AESGCM(key).decrypt(nonce, ciphertext, MAGIC)


def encrypt_vault(plaintext: bytes, master_password: str) -> bytes:
    salt = os.urandom(SALT_LEN)
    key = derive_key(master_password, salt)
    return encrypt_with_key(plaintext, key, salt)


def decrypt_vault(blob: bytes, master_password: str) -> bytes:
    if not blob.startswith(MAGIC):
        raise ValueError("Invalid vault format")
    offset = len(MAGIC)
    salt = blob[offset : offset + SALT_LEN]
    key = derive_key(master_password, salt)
    return decrypt_with_key(blob, key)
