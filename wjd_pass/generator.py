import secrets
import string

ALPHABET = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"


def generate_password(length: int = 24) -> str:
    if length < 12:
        raise ValueError("Use at least 12 characters")
    return "".join(secrets.choice(ALPHABET) for _ in range(length))
