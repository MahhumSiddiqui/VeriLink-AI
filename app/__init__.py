"""
VeriLink AI: application factory.

create_app() builds the whole web app in one place:
  settings -> database -> security (CSRF, rate limits, headers, sessions) -> pages -> error pages

Using a factory (instead of one global app) lets the tests build a fresh, isolated app
with throw-away secrets and a temporary database every time.
"""

from __future__ import annotations

import logging
import sqlite3
from pathlib import Path

from flask import Flask
from flask.helpers import get_debug_flag
from sqlalchemy import event, select
from sqlalchemy.engine import Engine
from werkzeug.middleware.proxy_fix import ProxyFix

from app.config import PROJECT_ROOT, ConfigError, build_config, load_secrets
from app.extensions import csrf, db, limiter, login_manager, migrate

THEMES = ("system", "dark", "light", "eyecare")
THEME_COOKIE = "verilink_theme"


@event.listens_for(Engine, "connect")
def _sqlite_pragmas(dbapi_connection, _record) -> None:
    """SQLite switches foreign keys OFF by default. Turn them on for every connection,
    so cascades work and orphan rows are refused (data integrity)."""
    if isinstance(dbapi_connection, sqlite3.Connection):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")    # readers do not block the writer
        cursor.execute("PRAGMA busy_timeout=5000")   # wait up to 5 s instead of failing when busy
        cursor.close()


def create_app(config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)

    # 1. Settings: from the secrets file outside the project, or a test configuration.
    app.config.update(config if config is not None else build_config(load_secrets()))
    if app.config["APP_ENV"] == "production" and get_debug_flag():
        raise ConfigError("Debug mode must never be switched on in production.")
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    if not app.config.get("SQLALCHEMY_DATABASE_URI"):
        app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + (Path(app.instance_path) / "verilink.db").as_posix()

    # 2. Behind Nginx on the server: trust exactly one proxy for the real client IP and HTTPS.
    if app.config.get("BEHIND_PROXY"):
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    # 3. Extensions.
    db.init_app(app)
    migrate.init_app(app, db, directory=str(PROJECT_ROOT / "migrations"), render_as_batch=True)
    csrf.init_app(app)
    limiter.init_app(app)
    _init_login(app)

    # 4. Security headers on every response, and session rules (timeouts, admin 2FA) on every request.
    from app.security import headers, sessions
    headers.init_app(app)
    sessions.init_app(app)

    # 5. Pages (blueprints). Each module owns its own URLs.
    from app.admin import bp as admin_bp
    from app.assistant import bp as assistant_bp
    from app.auth import bp as auth_bp
    from app.main import bp as main_bp
    from app.scanner import bp as scanner_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp, url_prefix="/auth")
    app.register_blueprint(scanner_bp)  # /scan, /dashboard, /history
    app.register_blueprint(assistant_bp, url_prefix="/assistant")
    app.register_blueprint(admin_bp, url_prefix="/admin")

    # 6. Safe error pages, theme for templates, command-line tools.
    from app.errors import register_error_handlers
    register_error_handlers(app)
    _init_theme(app)
    _register_commands(app)

    app.logger.setLevel(logging.INFO)
    return app


def _init_login(app: Flask) -> None:
    from app.models import User

    login_manager.init_app(app)
    login_manager.login_view = "auth.sign_in"
    login_manager.login_message = "Please sign in to continue."
    login_manager.login_message_category = "info"
    login_manager.session_protection = "strong"  # session is dropped if the browser or IP changes

    @login_manager.user_loader
    def load_user(session_token: str):
        # Sessions hold the random session token, not the user's id. Rotating the token
        # instantly signs the user out on every device.
        user = db.session.scalar(select(User).where(User.session_token == session_token))
        return user if user is not None and user.is_active else None  # deactivated = signed out at once


def _init_theme(app: Flask) -> None:
    from flask import request
    from flask_login import current_user

    @app.context_processor
    def _theme() -> dict:
        theme = "system"
        if getattr(current_user, "is_authenticated", False):
            theme = current_user.theme
        else:
            theme = request.cookies.get(THEME_COOKIE, "system")
        return {"theme": theme if theme in THEMES else "system"}  # only known values reach the page


def _register_commands(app: Flask) -> None:
    from app.cli import create_admin
    app.cli.add_command(create_admin)

    @app.cli.command("purge-audit-logs")
    def purge_audit_logs() -> None:
        """Delete audit log entries older than 90 days."""
        from app.security.audit import purge_old_entries
        print(f"Deleted {purge_old_entries()} old audit log entries.")
