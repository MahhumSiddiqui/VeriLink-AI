"""
Auth module: create account, sign in, 2FA, email verification, password reset, sign out,
and the security part of Settings (password, 2FA, recovery codes, sessions, delete account).
"""

from flask import Blueprint

bp = Blueprint("auth", __name__)

from app.auth import routes  # noqa: E402,F401  (registers the routes on bp)
