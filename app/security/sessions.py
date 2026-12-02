"""
VeriLink AI: session rules (SR-07, SR-12, FR-15).

- Every sign-in starts a brand-new session (old session data is wiped: no session fixation).
- Signed out after 30 minutes without activity, and after 12 hours in total.
- Admins without 2FA are sent to the 2FA setup page before they can do anything else.
- After sign-in, the "next" page is only followed if it is a page on VeriLink AI itself
  (stops open redirects to phishing sites).
"""

from __future__ import annotations

import time
from urllib.parse import urlsplit

from flask import Flask, current_app, flash, redirect, request, session, url_for
from flask_login import current_user, login_user, logout_user

SIGNED_IN_AT = "_signed_in_at"
LAST_SEEN = "_last_seen"
ADMIN_2FA_ALLOWED = {"auth.two_factor_setup", "auth.sign_out", "static", "main.health"}


def start_session(user) -> None:
    session.clear()
    login_user(user, fresh=True)
    session.permanent = True  # cookie expires after PERMANENT_SESSION_LIFETIME (12 hours)
    now = time.time()
    session[SIGNED_IN_AT] = now
    session[LAST_SEEN] = now


def end_session() -> None:
    logout_user()
    session.clear()


def safe_next(target: str | None) -> str | None:
    if not target or len(target) > 512:
        return None
    if not target.startswith("/") or target.startswith("//") or "\\" in target:
        return None
    if any(ord(ch) < 32 for ch in target):
        return None
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return None
    return target


def init_app(app: Flask) -> None:
    @app.before_request
    def _enforce_session_rules():
        if request.endpoint in (None, "static") or not current_user.is_authenticated:
            return None
        now = time.time()
        idle_limit = current_app.config["IDLE_TIMEOUT_MINUTES"] * 60
        total_limit = current_app.config["PERMANENT_SESSION_LIFETIME"].total_seconds()
        started, last_seen = session.get(SIGNED_IN_AT), session.get(LAST_SEEN)
        if started is None or last_seen is None or now - last_seen > idle_limit or now - started > total_limit:
            end_session()
            flash("You were signed out for your safety. Please sign in again.", "info")
            return None
        session[LAST_SEEN] = now

        if current_user.is_admin and not current_user.totp_enabled and request.endpoint not in ADMIN_2FA_ALLOWED:
            flash("Admins must turn on two-factor authentication before continuing.", "info")
            return redirect(url_for("auth.two_factor_setup"))
        return None
