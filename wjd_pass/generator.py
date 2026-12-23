"""Password generation and strength analysis utilities."""

from __future__ import annotations

import math
import secrets
import string

LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"
AMBIGUOUS = set("Il1O0o|`'\"{}[]()/\\")

# Small, memorable word list for passphrase generation (Diceware-style selection).
WORDLIST = (
    "acorn amber anchor apple arrow atlas autumn badge bamboo basket beacon "
    "berry blossom bold bridge brook butter cactus camel candle canyon cedar "
    "cherry cipher cliff cloud cobalt comet copper coral cosmos crane crystal "
    "dawn delta desert drifter eagle echo ember falcon fable feather fern fjord "
    "flame flint forest fossil frost galaxy garden garnet glacier globe golden "
    "granite harbor hazel helix honey horizon island ivory jade jaguar jasmine "
    "jungle kernel kettle lagoon lantern lark laser lemon lily linen lotus lunar "
    "magnet maple marble meadow melon meteor mint mirror monsoon moss nebula "
    "nectar nickel noble north oasis ocean olive onyx opal orbit orchid otter "
    "panda papaya parrot pebble pepper phoenix pine planet plume pollen prism "
    "pulse quartz quill radar raven reef ribbon river robin ruby saddle saffron "
    "sage salmon sapphire satin shadow shell silver solar spark spruce star "
    "stone storm summit sunset swift temple thistle thunder timber topaz trail "
    "tulip tundra umber valley velvet violet walnut wave willow winter wolf "
    "zephyr zinc"
).split()

COMMON_WEAK = {
    "123456", "password", "123456789", "12345", "12345678", "qwerty",
    "1234567", "111111", "1234567890", "123123", "abc123", "password1",
    "iloveyou", "admin", "welcome", "monkey", "letmein", "dragon",
    "football", "master", "sunshine", "princess", "login", "passw0rd",
}


def _pool(password: str) -> int:
    pool = 0
    if any(c in LOWERCASE for c in password):
        pool += 26
    if any(c in UPPERCASE for c in password):
        pool += 26
    if any(c in DIGITS for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += len(SYMBOLS)
    return max(pool, 1)


def generate_password(
    length: int = 24,
    *,
    use_lower: bool = True,
    use_upper: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    avoid_ambiguous: bool = False,
) -> str:
    """Generate a cryptographically secure random password.

    Guarantees at least one character from every enabled character class.
    """
    if length < 4:
        raise ValueError("Use at least 4 characters")
    if length > 4096:
        raise ValueError("Password length is too large")

    classes: list[str] = []
    if use_lower:
        classes.append(LOWERCASE)
    if use_upper:
        classes.append(UPPERCASE)
    if use_digits:
        classes.append(DIGITS)
    if use_symbols:
        classes.append(SYMBOLS)

    if not classes:
        raise ValueError("At least one character class must be enabled")

    if avoid_ambiguous:
        classes = ["".join(c for c in cls if c not in AMBIGUOUS) for cls in classes]
        classes = [cls for cls in classes if cls]

    if length < len(classes):
        raise ValueError("Length is too short for the enabled character classes")

    alphabet = "".join(classes)
    chars = [secrets.choice(cls) for cls in classes]
    chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def generate_passphrase(words: int = 4, separator: str = "-", capitalize: bool = False) -> str:
    """Generate a Diceware-style passphrase from the built-in word list."""
    if words < 3:
        raise ValueError("Use at least 3 words for a passphrase")
    if words > 32:
        raise ValueError("Too many words")
    chosen = [secrets.choice(WORDLIST) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    return separator.join(chosen)


def password_strength(password: str) -> dict:
    """Score a password on a 0-4 scale and estimate entropy in bits."""
    if not password:
        return {
            "score": 0,
            "label": "Empty",
            "entropy_bits": 0.0,
            "suggestions": ["Enter a password"],
        }

    suggestions: list[str] = []
    lowered = password.lower()

    if lowered in COMMON_WEAK:
        return {
            "score": 0,
            "label": "Very Weak",
            "entropy_bits": 0.0,
            "suggestions": ["This is a commonly used password", "Use a generated password instead"],
        }

    pool = _pool(password)
    entropy = len(password) * math.log2(pool)

    # Penalize simple repetition and sequential runs.
    unique_ratio = len(set(password)) / len(password)
    if len(password) >= 4 and unique_ratio < 0.4:
        entropy *= 0.6
        suggestions.append("Avoid repeating the same characters")
    if any(seq in lowered for seq in ("abcdef", "123456", "qwerty", "password")):
        entropy *= 0.6
        suggestions.append("Avoid common words and keyboard sequences")

    if len(password) < 12:
        suggestions.append("Use at least 12 characters (16+ recommended)")
    if not any(c.islower() for c in password):
        suggestions.append("Add lowercase letters")
    if not any(c.isupper() for c in password):
        suggestions.append("Add uppercase letters")
    if not any(c.isdigit() for c in password):
        suggestions.append("Add digits")
    if not any(not c.isalnum() for c in password):
        suggestions.append("Add symbols")
    if len(password) < 16 and not suggestions:
        suggestions.append("Consider 16 or more characters")

    if entropy < 28:
        score, label = 0, "Very Weak"
    elif entropy < 36:
        score, label = 1, "Weak"
    elif entropy < 60:
        score, label = 2, "Fair"
    elif entropy < 80:
        score, label = 3, "Strong"
    else:
        score, label = 4, "Very Strong"

    return {
        "score": score,
        "label": label,
        "entropy_bits": round(entropy, 1),
        "suggestions": suggestions,
    }


def strength_bar(score: int) -> str:
    """Return a compact visual strength bar for a 0-4 score."""
    return "█" * (score + 1) + "░" * (4 - score)
