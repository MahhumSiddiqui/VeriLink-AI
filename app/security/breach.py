"""
VeriLink AI: leaked-password check with Have I Been Pwned (SR-02).

k-anonymity: the password is turned into a SHA-1 fingerprint and ONLY its first 5 characters
are sent. The service returns every leaked fingerprint that starts with those 5 characters
(hundreds of them, plus random padding), and the match is checked here on our server.
So the service never learns the password or even its full fingerprint.

SHA-1 is used only because that is the format of the breach database. It is never used to
store passwords (those use Argon2id).

If the service cannot be reached, sign-up is not blocked (availability), the offline rules
in passwords.py still apply, and a warning is written to the server log.
"""

from __future__ import annotations

import hashlib
from urllib.error import URLError
from urllib.request import Request, urlopen

from flask import current_app

API_URL = "https://api.pwnedpasswords.com/range/"
TIMEOUT_SECONDS = 4


def fingerprint(password: str) -> tuple[str, str]:
    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    return digest[:5], digest[5:]


def fetch_range(prefix: str) -> str | None:
    """Ask the service for all leaked fingerprints starting with `prefix` (5 hex characters)."""
    request = Request(API_URL + prefix, headers={"Add-Padding": "true", "User-Agent": "VeriLink-AI-password-check"})
    try:
        # Reviewed for Bandit B310: fixed https:// address, only a 5-character hex prefix is added.
        with urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # nosec B310
            return response.read(2_000_000).decode("utf-8", "replace")
    except (URLError, TimeoutError, OSError):
        current_app.logger.warning("Leaked-password service unreachable; offline checks only")
        return None


def is_pwned(password: str) -> bool:
    prefix, suffix = fingerprint(password)
    body = fetch_range(prefix)
    if body is None:
        return False
    for line in body.splitlines():
        candidate, _, count = line.partition(":")
        if candidate.strip() == suffix and count.strip().isdigit() and int(count) > 0:  # padding rows have count 0
            return True
    return False
