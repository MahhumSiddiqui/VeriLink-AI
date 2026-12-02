"""
VeriLink AI: HTTP security headers on every response (SR-15, SR-21).

Written by hand instead of using an extra package: fewer dependencies means a smaller
supply chain (OWASP A03), and every header is visible and testable here.
"""

from __future__ import annotations

import secrets

from flask import Flask, g, request
from flask_login import current_user


def _csp(nonce: str, production: bool) -> str:
    policy = [
        "default-src 'self'",
        f"script-src 'self' 'nonce-{nonce}'",   # only our own scripts, plus inline ones we sign per request
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self'",
        "object-src 'none'",                     # no plugins (Flash, Java)
        "base-uri 'none'",                       # stops <base> tag hijacking
        "form-action 'self'",                    # forms can only submit to VeriLink AI
        "frame-ancestors 'none'",                # nobody can frame the site (clickjacking)
    ]
    if production:
        policy.append("upgrade-insecure-requests")
    return "; ".join(policy)


def init_app(app: Flask) -> None:
    @app.before_request
    def _create_nonce() -> None:
        g.csp_nonce = secrets.token_urlsafe(16)  # new random value for every request

    @app.context_processor
    def _nonce_for_templates() -> dict:
        return {"csp_nonce": lambda: g.get("csp_nonce", "")}

    @app.after_request
    def _set_headers(response):
        production = app.config.get("APP_ENV") == "production"
        headers = response.headers
        headers["Content-Security-Policy"] = _csp(g.get("csp_nonce", ""), production)
        headers["X-Content-Type-Options"] = "nosniff"        # no guessing of file types
        headers["X-Frame-Options"] = "DENY"                  # older browsers: no framing
        headers["Referrer-Policy"] = "no-referrer"           # never leak our URLs to other sites
        headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        headers["Cross-Origin-Opener-Policy"] = "same-origin"
        headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if app.config.get("HSTS_ENABLED"):
            headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"  # HTTPS only, 1 year
        if getattr(current_user, "is_authenticated", False) or request.blueprint == "auth":
            headers["Cache-Control"] = "no-store"            # personal and sign-in pages are never cached
        return response
