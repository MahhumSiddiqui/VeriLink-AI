"""
Admin module: dashboard, users, scans and reports, allow/block lists, audit logs.

Access control is DENY BY DEFAULT (SR-09, OWASP A01 Broken Access Control):
the check runs before EVERY admin page, so a new admin page can never be left
unprotected by accident. Anyone who is not a signed-in admin gets 403.
"""

from flask import Blueprint, abort
from flask_login import current_user

bp = Blueprint("admin", __name__)


@bp.before_request
def _require_admin() -> None:
    if not (current_user.is_authenticated and current_user.is_admin):
        abort(403)


@bp.get("/")
def dashboard():
    # Placeholder until Step 9 builds the real admin dashboard.
    return {"status": "admin area"}
