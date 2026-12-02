"""
VeriLink AI: the 9 database tables (design.md, section 4).

Security notes:
- Passwords, tokens and recovery codes are stored ONLY as hashes. The 2FA secret is encrypted.
- Pages use the random public_id, never the internal id, so records cannot be guessed (SR-10).
- CHECK constraints make the database itself refuse impossible values (defence in depth).
- Deleting a user deletes their scans, reports, tokens, codes and usage rows (FR-17);
  audit log entries keep the action but lose the link to the user.
- All times are stored in UTC.
"""

from __future__ import annotations

import secrets
from datetime import date, datetime, timezone

from flask_login import UserMixin
from sqlalchemy import CheckConstraint, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.extensions import db


def utcnow() -> datetime:
    """Current time in UTC (stored without a time zone, always meaning UTC)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def new_public_id() -> str:
    return secrets.token_urlsafe(16)  # 128 random bits


def new_session_token() -> str:
    return secrets.token_urlsafe(32)  # 256 random bits


class User(UserMixin, db.Model):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('user', 'admin')", name="role_valid"),
        CheckConstraint("theme IN ('system', 'dark', 'light', 'eyecare')", name="theme_valid"),
        CheckConstraint("failed_logins >= 0", name="failed_logins_positive"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    public_id: Mapped[str] = mapped_column(String(32), unique=True, default=new_public_id)
    name: Mapped[str] = mapped_column(String(80))
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))          # Argon2id, never the password
    role: Mapped[str] = mapped_column(String(10), default="user")
    is_verified: Mapped[bool] = mapped_column(default=False)
    active: Mapped[bool] = mapped_column(default=True)
    totp_secret_enc: Mapped[str | None] = mapped_column(Text)        # Fernet-encrypted 2FA secret
    totp_enabled: Mapped[bool] = mapped_column(default=False)
    totp_last_step: Mapped[int | None]                              # last 2FA code used (stops replays)
    failed_logins: Mapped[int] = mapped_column(default=0)
    locked_until: Mapped[datetime | None]
    session_token: Mapped[str] = mapped_column(String(64), unique=True, default=new_session_token)
    theme: Mapped[str] = mapped_column(String(10), default="system")
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_login_at: Mapped[datetime | None]

    scans: Mapped[list[Scan]] = relationship(back_populates="user", cascade="all, delete-orphan",
                                             passive_deletes=True)

    # Flask-Login identifies a session by this value. Changing it logs the user out
    # everywhere ("log out of all devices", password change).
    def get_id(self) -> str:
        return self.session_token

    def rotate_session_token(self) -> None:
        self.session_token = new_session_token()

    @property
    def is_active(self) -> bool:  # deactivated accounts cannot sign in
        return bool(self.active)

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


class RecoveryCode(db.Model):
    __tablename__ = "recovery_codes"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    code_hash: Mapped[str] = mapped_column(String(255))
    used_at: Mapped[datetime | None]


class AuthToken(db.Model):
    __tablename__ = "auth_tokens"
    __table_args__ = (
        CheckConstraint("purpose IN ('verify_email', 'reset_password')", name="purpose_valid"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    purpose: Mapped[str] = mapped_column(String(20))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)  # SHA-256 of the emailed token
    expires_at: Mapped[datetime]
    used_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class ModelVersion(db.Model):
    __tablename__ = "model_versions"

    id: Mapped[int] = mapped_column(primary_key=True)
    version: Mapped[str] = mapped_column(String(20), unique=True)
    algorithm: Mapped[str] = mapped_column(String(60))
    metrics: Mapped[str] = mapped_column(Text)           # JSON copy of the model card's metrics
    sha256: Mapped[str] = mapped_column(String(64))
    is_active: Mapped[bool] = mapped_column(default=False)
    trained_at: Mapped[datetime | None]


class Scan(db.Model):
    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint("verdict IN ('safe', 'suspicious', 'fake')", name="verdict_valid"),
        CheckConstraint("risk_score BETWEEN 0 AND 100", name="risk_score_range"),
        CheckConstraint("decided_by IN ('model', 'allowlist', 'blocklist')", name="decided_by_valid"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    public_id: Mapped[str] = mapped_column(String(32), unique=True, default=new_public_id)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(Text)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    verdict: Mapped[str] = mapped_column(String(12))
    risk_score: Mapped[int]
    decided_by: Mapped[str] = mapped_column(String(10), default="model")
    reasons: Mapped[str] = mapped_column(Text, default="[]")  # JSON list of plain-language reasons
    model_version_id: Mapped[int | None] = mapped_column(ForeignKey("model_versions.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)

    user: Mapped[User | None] = relationship(back_populates="scans")


class Report(db.Model):
    __tablename__ = "reports"
    __table_args__ = (
        CheckConstraint("suggested_label IN ('safe', 'suspicious', 'fake')", name="label_valid"),
        CheckConstraint("status IN ('pending', 'approved', 'rejected')", name="status_valid"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    public_id: Mapped[str] = mapped_column(String(32), unique=True, default=new_public_id)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    suggested_label: Mapped[str] = mapped_column(String(12))
    comment: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(10), default="pending", index=True)
    reviewed_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    reviewed_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class DomainList(db.Model):
    __tablename__ = "domain_lists"
    __table_args__ = (CheckConstraint("list_type IN ('allow', 'block')", name="list_type_valid"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    domain: Mapped[str] = mapped_column(String(255), unique=True)
    list_type: Mapped[str] = mapped_column(String(5))
    reason: Mapped[str] = mapped_column(Text)
    added_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    action: Mapped[str] = mapped_column(String(50), index=True)
    ip_address: Mapped[str | None] = mapped_column(String(45))
    details: Mapped[str | None] = mapped_column(Text)  # JSON, never secrets (see security/audit.py)
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)


class AssistantUsage(db.Model):
    __tablename__ = "assistant_usage"
    __table_args__ = (
        UniqueConstraint("user_id", "day", name="uq_assistant_usage_user_day"),
        CheckConstraint("message_count >= 0 AND blocked_count >= 0", name="counts_positive"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    day: Mapped[date]
    message_count: Mapped[int] = mapped_column(default=0)
    blocked_count: Mapped[int] = mapped_column(default=0)


ALL_TABLES = (
    "users", "recovery_codes", "auth_tokens", "model_versions", "scans",
    "reports", "domain_lists", "audit_logs", "assistant_usage",
)
