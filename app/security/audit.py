"""
VeriLink AI: audit logging of security events (SR-23, STRIDE: Repudiation).

Each entry records WHO did WHAT, from WHICH IP address, and WHEN.
Secrets are never written: any detail whose name looks sensitive is dropped first.
Entries older than 90 days are deleted by `flask purge-audit-logs` (NFR-09).
"""

from __future__ import annotations

import json
from datetime import timedelta

from flask import current_app, has_request_context, request
from sqlalchemy import delete
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db
from app.models import AuditLog, utcnow

SENSITIVE_WORDS = ("password", "token", "secret", "code", "otp", "pepper", "key", "hash")
RETENTION_DAYS = 90


def clean_details(details: dict | None) -> dict:
    """Remove anything whose name suggests a secret (defence in depth)."""
    if not details:
        return {}
    return {k: v for k, v in details.items() if not any(word in k.lower() for word in SENSITIVE_WORDS)}


def log_event(action: str, user=None, details: dict | None = None) -> None:
    """Write one audit entry. A logging failure never breaks the user's request."""
    safe = clean_details(details)
    entry = AuditLog(
        user_id=getattr(user, "id", None),
        action=action[:50],
        ip_address=request.remote_addr if has_request_context() else None,
        details=json.dumps(safe, default=str)[:2000] if safe else None,
    )
    try:
        db.session.add(entry)
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        current_app.logger.exception("Could not write audit log entry for action %s", action)


def purge_old_entries(days: int = RETENTION_DAYS) -> int:
    """Delete audit entries older than `days`. Returns how many were deleted."""
    cutoff = utcnow() - timedelta(days=days)
    result = db.session.execute(delete(AuditLog).where(AuditLog.created_at < cutoff))
    db.session.commit()
    return result.rowcount or 0
