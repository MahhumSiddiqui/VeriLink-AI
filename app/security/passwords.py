"""
VeriLink AI: password hashing and password rules (SR-01, SR-02, NIST SP 800-63B).

Hashing:
- Argon2id with 19 MiB memory, 2 iterations, 1 thread (the OWASP minimum settings).
- argon2 adds a unique random salt to every hash automatically.
- Before hashing, the password is mixed with the PEPPER (a secret kept only in the secrets file)
  using HMAC-SHA256. A stolen database alone is useless: without the pepper, the hashes
  cannot even be attacked offline.
- Nobody, not even the admin, can turn a hash back into the password.

Rules (NIST SP 800-63B):
- 15 to 128 characters, any characters allowed, no forced symbols, pasting allowed.
- Blocked: very common or patterned passwords, passwords containing the user's name,
  email or the site name, and passwords found in data breaches (see breach.py).
"""

from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from flask import current_app

from app.security.breach import is_pwned

MIN_LENGTH = 15
MAX_LENGTH = 128

_HASHER = PasswordHasher(time_cost=2, memory_cost=19 * 1024, parallelism=1, hash_len=32, salt_len=16)
_DUMMY_HASH: str | None = None

# Common long passwords and patterns. The breach check covers millions more.
COMMON_PASSWORDS = {
    "passwordpassword", "password12345678", "password123456789", "passwordpassword1",
    "123456789012345", "1234567890123456", "12345678901234567890", "098765432109876",
    "qwertyuiopasdfgh", "qwertyuiopasdfghjkl", "qwertyuiopasdfghjklzxcvbnm", "qwertyqwertyqwerty",
    "qwerty1234567890", "1qaz2wsx3edc4rfv", "1q2w3e4r5t6y7u8i", "zaq12wsxcde34rfv",
    "abcdefghijklmnop", "abcdefghijklmnopqrstuvwxyz", "abcdefghijk12345", "abc123abc123abc",
    "iloveyouiloveyou", "letmeinletmein1", "welcomewelcome1", "adminadminadmin", "administrator123",
    "changemechangeme", "trustno1trustno1", "football12345678", "baseball12345678", "superman12345678",
    "monkeymonkeymonkey", "dragondragondragon", "sunshinesunshine", "princessprincess",
    "correcthorsebatterystaple", "thequickbrownfox", "thequickbrownfoxjumpsoverthelazydog",
    "pakistanzindabad", "pakistan12345678", "karachi123456789", "iloveyou12345678",
}
_SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "01234567890123456789",
    "qwertyuiopasdfghjklzxcvbnm",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",
)


def normalize(password: str) -> str:
    """Unicode normalisation (NFKC), so the same password typed on different devices matches."""
    return unicodedata.normalize("NFKC", password or "")


def _peppered(password: str) -> str:
    key = current_app.config["PASSWORD_PEPPER"].encode("utf-8")
    return hmac.new(key, normalize(password).encode("utf-8"), hashlib.sha256).hexdigest()


def hash_password(password: str) -> str:
    return _HASHER.hash(_peppered(password))


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _HASHER.verify(stored_hash, _peppered(password))
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(stored_hash: str) -> bool:
    """True when the hash was made with older settings and should be upgraded at sign-in."""
    try:
        return _HASHER.check_needs_rehash(stored_hash)
    except InvalidHashError:
        return True


def burn_time(password: str) -> None:
    """Do the same slow work as a real check when the email is unknown, so response times
    do not reveal which emails have accounts (user enumeration, SR-04)."""
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = _HASHER.hash("verilink-timing-dummy")
    verify_password(_DUMMY_HASH, password)


def _too_easy(compact: str) -> bool:
    if compact in COMMON_PASSWORDS or len(set(compact)) <= 3:
        return True
    if any(compact in sequence or compact in sequence[::-1] for sequence in _SEQUENCES):
        return True
    for size in range(1, 5):  # a short block repeated, like "abcabcabcabcabc"
        if (compact[:size] * (len(compact) // size + 1))[: len(compact)] == compact:
            return True
    return False


def password_problems(password: str, email: str = "", name: str = "", check_breach: bool = True) -> list[str]:
    """Return a list of plain-language problems. An empty list means the password is accepted."""
    password = normalize(password)
    if len(password) < MIN_LENGTH:
        return [f"Use at least {MIN_LENGTH} characters. A short phrase of 3 or 4 random words works well."]
    if len(password) > MAX_LENGTH:
        return [f"Use at most {MAX_LENGTH} characters."]

    compact = re.sub(r"\s+", "", password.lower())
    if _too_easy(compact):
        return ["This password is too common or too easy to guess. Try a phrase of random words."]

    context = {"verilink"}
    local_part = email.split("@", 1)[0].lower()
    if len(local_part) >= 4:
        context.add(local_part)
    context.update(part for part in re.split(r"\W+", name.lower()) if len(part) >= 4)
    if any(word in compact for word in context):
        return ["Do not use your name, your email or the site name in your password."]

    if check_breach and current_app.config.get("HIBP_ENABLED", True) and is_pwned(password):
        return ["This password has appeared in a data breach, so attackers already know it. Please choose another."]
    return []
