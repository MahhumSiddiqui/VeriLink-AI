"""
VeriLink AI: single-use email tokens for verification and password reset (SR-06).

- Each token is 256 random bits (secrets.token_urlsafe(32)).
- Only its SHA-256 fingerprint is stored, so a stolen database cannot be used to reset passwords.
- Tokens expire (verification 24 hours, reset 30 minutes) and work only once.
- Asking for a new token cancels the older unused ones.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import timedelta

from sqlalchemy import select, update

from app.extensions import db
from app.models import AuthToken, User, utcnow

LIFETIMES = {
    "verify_email": timedelta(hours=24),
    "reset_password": timedelta(minutes=30),
}
MAX_TOKEN_LENGTH = 100


def _fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def issue_token(user: User, purpose: str) -> str:
    now = utcnow()
    db.session.execute(
        update(AuthToken)
        .where(AuthToken.user_id == user.id, AuthToken.purpose == purpose, AuthToken.used_at.is_(None))
        .values(used_at=now)
    )
    token = secrets.token_urlsafe(32)
    db.session.add(AuthToken(user_id=user.id, purpose=purpose, token_hash=_fingerprint(token),
                             created_at=now, expires_at=now + LIFETIMES[purpose]))
    db.session.commit()
    return token


def find_valid_token(token: str, purpose: str) -> AuthToken | None:
    if not token or len(token) > MAX_TOKEN_LENGTH:
        return None
    record = db.session.scalar(select(AuthToken).where(AuthToken.token_hash == _fingerprint(token)))
    if record is None or record.purpose != purpose or record.used_at is not None or record.expires_at < utcnow():
        return None
    return record


def use_token(token: str, purpose: str) -> User | None:
    """Mark the token as used and return its user, or None if it is invalid, used or expired."""
    record = find_valid_token(token, purpose)
    if record is None:
        return None
    record.used_at = utcnow()
    db.session.commit()
    return db.session.get(User, record.user_id)
