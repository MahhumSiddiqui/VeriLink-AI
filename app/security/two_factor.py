"""
VeriLink AI: two-factor authentication (SR-05, FR-13).

- TOTP (time-based one-time password, RFC 6238): the authenticator app and the server share a
  random secret and both compute a new 6-digit code every 30 seconds.
- The shared secret is encrypted with Fernet (AES + HMAC from the cryptography library) before it
  is saved, using the FERNET_KEY from the secrets file. A stolen database does not reveal it.
- Replay protection: a code that was already used once cannot be used again.
- 8 one-time recovery codes are created for a lost phone. Only their HMAC fingerprints
  (keyed with the pepper) are stored, so even the admin cannot read them.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import secrets
import time

import pyotp
import qrcode
import qrcode.image.svg
from cryptography.fernet import Fernet, InvalidToken
from flask import current_app

ISSUER = "VeriLink AI"
RECOVERY_CODE_COUNT = 8
_CODE_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o, 1/l/i look-alikes


def _fernet() -> Fernet:
    return Fernet(current_app.config["FERNET_KEY"].encode())


def new_secret() -> str:
    return pyotp.random_base32()  # 160 random bits


def encrypt_secret(secret: str) -> str:
    return _fernet().encrypt(secret.encode()).decode()


def decrypt_secret(token: str | None) -> str | None:
    if not token:
        return None
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken:
        return None


def provisioning_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=ISSUER)


def qr_code_data_uri(uri: str) -> str:
    """QR code as an SVG image made on our own server (no outside QR service sees the secret)."""
    image = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=10, border=2)
    buffer = io.BytesIO()
    image.save(buffer)
    return "data:image/svg+xml;base64," + base64.b64encode(buffer.getvalue()).decode()


def verify_code(secret: str, code: str, last_step: int | None) -> int | None:
    """Check a 6-digit code. Accepts the previous, current and next 30-second window (clock drift).
    Returns the time step on success (store it to block replays), or None."""
    code = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(code) != 6:
        return None
    totp = pyotp.TOTP(secret)
    now = int(time.time())
    for offset in (-1, 0, 1):
        moment = now + offset * totp.interval
        if hmac.compare_digest(totp.at(moment), code):
            step = moment // totp.interval
            if last_step is not None and step <= last_step:
                return None  # this code (or an older one) was already used
            return step
    return None


def new_recovery_codes() -> list[str]:
    codes = []
    for _ in range(RECOVERY_CODE_COUNT):
        raw = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(10))
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes


def recovery_code_hash(code: str) -> str:
    cleaned = "".join(ch for ch in (code or "").lower() if ch.isalnum())
    key = current_app.config["PASSWORD_PEPPER"].encode()
    return hmac.new(key, cleaned.encode(), hashlib.sha256).hexdigest()


def looks_like_recovery_code(code: str) -> bool:
    cleaned = "".join(ch for ch in (code or "").lower() if ch.isalnum())
    return len(cleaned) == 10 and not cleaned.isdigit()
