"""
VeriLink AI: account logic shared by the sign-in pages and the create-admin command.
Kept apart from the pages so each rule lives in exactly one place and is easy to test.
"""

from __future__ import annotations

from datetime import timedelta

from email_validator import EmailNotValidError, validate_email
from flask import current_app
from sqlalchemy import delete, select

from app.email import external_url, send_email
from app.extensions import db
from app.models import RecoveryCode, User, utcnow
from app.security import two_factor
from app.security.audit import log_event
from app.security.passwords import hash_password


def normalize_email(raw: str | None) -> str | None:
    """Check the email's format (no internet lookups) and return it in lower case, or None."""
    try:
        return validate_email((raw or "").strip(), check_deliverability=False).normalized.lower()
    except EmailNotValidError:
        return None


def clean_name(raw: str | None) -> str | None:
    name = " ".join((raw or "").split())  # trims and removes line breaks and tabs
    if not 1 <= len(name) <= 80 or any(ord(ch) < 32 for ch in name):
        return None
    return name


def find_user(email: str | None) -> User | None:
    if not email:
        return None
    return db.session.scalar(select(User).where(User.email == email))


def is_locked(user: User) -> bool:
    return user.locked_until is not None and user.locked_until > utcnow()


def record_failed_attempt(user: User) -> bool:
    """Count a wrong password or code. Returns True if this attempt locked the account."""
    user.failed_logins += 1
    locked = user.failed_logins >= current_app.config["MAX_FAILED_LOGINS"]
    if locked:
        user.locked_until = utcnow() + timedelta(minutes=current_app.config["LOCKOUT_MINUTES"])
        user.failed_logins = 0
    db.session.commit()
    if locked:
        log_event("account_locked", user)
        send_alert(user, "Your account was locked for 15 minutes after 5 wrong sign-in attempts")
    return locked


def clear_failed_attempts(user: User) -> None:
    user.failed_logins = 0
    user.locked_until = None


def set_password(user: User, password: str) -> None:
    """Save a new password and sign the account out everywhere else (new session token)."""
    user.password_hash = hash_password(password)
    user.rotate_session_token()
    clear_failed_attempts(user)


def create_user(name: str, email: str, password: str, role: str = "user", verified: bool = False) -> User:
    user = User(name=name, email=email, password_hash=hash_password(password), role=role, is_verified=verified)
    db.session.add(user)
    db.session.commit()
    return user


def replace_recovery_codes(user: User) -> list[str]:
    db.session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    codes = two_factor.new_recovery_codes()
    db.session.add_all(RecoveryCode(user_id=user.id, code_hash=two_factor.recovery_code_hash(code)) for code in codes)
    db.session.commit()
    return codes


def remaining_recovery_codes(user: User) -> int:
    return len(db.session.scalars(select(RecoveryCode.id).where(
        RecoveryCode.user_id == user.id, RecoveryCode.used_at.is_(None))).all())


def check_second_factor(user: User, code: str) -> str | None:
    """Accept a 6-digit app code or an unused recovery code. Returns "app", "recovery" or None."""
    if two_factor.looks_like_recovery_code(code):
        record = db.session.scalar(select(RecoveryCode).where(
            RecoveryCode.user_id == user.id,
            RecoveryCode.code_hash == two_factor.recovery_code_hash(code),
            RecoveryCode.used_at.is_(None),
        ))
        if record is None:
            return None
        record.used_at = utcnow()
        db.session.commit()
        return "recovery"
    secret = two_factor.decrypt_secret(user.totp_secret_enc)
    step = two_factor.verify_code(secret, code, user.totp_last_step) if secret else None
    if step is None:
        return None
    user.totp_last_step = step
    db.session.commit()
    return "app"


def send_alert(user: User, event: str) -> None:
    """Security email (FR-16): the owner hears about every important change to the account."""
    send_email(user.email, "Security notice", "alert", name=user.name, event=event,
               when=utcnow().strftime("%B %d, %Y at %H:%M UTC"),
               reset_link=external_url("auth.forgot_password"))
