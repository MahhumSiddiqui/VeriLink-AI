"""
Admin module (Step 9): dashboard, users, scans and reports, allow/block lists, audit logs.

Access control is DENY BY DEFAULT (SR-09, OWASP A01 Broken Access Control):
the check runs before EVERY admin page, so a new admin page can never be left
unprotected by accident. Anyone who is not a signed-in admin gets 403.
Admins without 2FA never reach these pages: app/security/sessions.py sends them to the
2FA setup page first (SR-05). Every change an admin makes is written to the audit log (SR-23).
"""

from flask import Blueprint, abort
from flask_login import current_user

bp = Blueprint("admin", __name__)


@bp.before_request
def _require_admin() -> None:
    if not (current_user.is_authenticated and current_user.is_admin):
        abort(403)


from app.admin import routes  # noqa: E402,F401  (registers the pages on bp)
