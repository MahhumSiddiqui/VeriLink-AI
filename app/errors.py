"""
VeriLink AI: safe error pages (SR-22, OWASP A10 Mishandling of Exceptional Conditions).

Users see a short, friendly message. Technical details (stack traces, SQL, file paths)
go only to the server log, never to the browser, so attackers learn nothing from errors.
"""

from __future__ import annotations

from flask import Flask, jsonify, render_template, request
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException

from app.extensions import db

MESSAGES = {
    400: ("Bad request", "The request could not be understood. Please go back and try again."),
    401: ("Sign in needed", "Please sign in to continue."),
    403: ("Access denied", "You do not have permission to open this page."),
    404: ("Page not found", "This page does not exist or has been moved."),
    405: ("Not allowed", "This action is not allowed on this page."),
    413: ("Too large", "What you sent is too large. Please send something smaller."),
    429: ("Too many requests", "You are going too fast. Please wait a moment and try again."),
    500: ("Something went wrong", "An unexpected error happened on our side. Please try again later."),
}


def _render(code: int, title: str | None = None, message: str | None = None, headers=None):
    default_title, default_message = MESSAGES.get(code, MESSAGES[500])
    title, message = title or default_title, message or default_message
    if request.accept_mimetypes.best == "application/json":
        return jsonify(error=title, message=message), code, headers or {}
    return render_template("errors.html", code=code, title=title, message=message), code, headers or {}


def register_error_handlers(app: Flask) -> None:
    @app.errorhandler(CSRFError)
    def _csrf_error(error: CSRFError):
        app.logger.warning("CSRF check failed on %s %s", request.method, request.path)
        return _render(400, "Form expired", "This form has expired or is not valid. Please reload the page and try again.")

    @app.errorhandler(HTTPException)
    def _http_error(error: HTTPException):
        code = error.code or 500
        # Keep useful headers (for example "Allow" on 405) but never the default HTML body.
        keep = {k: v for k, v in error.get_headers() if k.lower() != "content-type"}
        if code == 429 and request.blueprint == "scanner":
            return _render(429, "Scan limit reached", "Guests can check 5 links per hour and signed-in users 60. "
                           "Please wait a little, or sign in to check more links.", headers=keep)
        return _render(code if code in MESSAGES else 500, headers=keep)

    @app.errorhandler(Exception)
    def _unexpected_error(error: Exception):
        db.session.rollback()  # leave the database in a clean state
        app.logger.exception("Unhandled error on %s %s", request.method, request.path)  # details to the log only
        return _render(500)
