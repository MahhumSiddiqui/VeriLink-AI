"""
Shared test setup. Every test gets a brand-new app with random throw-away secrets and its
own temporary database, so tests never touch real secrets or real user data, and CI needs
no secrets at all.
"""

from __future__ import annotations

import re
import time

import pytest
from flask_login.utils import _create_identifier

from app import create_app
from app.config import testing_config
from app.extensions import db as _db
from app.models import User


def make_app(tmp_path, **overrides):
    config = testing_config("sqlite:///" + (tmp_path / "test.db").as_posix())  # forward slashes work on Windows too
    # Tests never use the real trained model in ml/models (results would depend on whose laptop runs them).
    # Scanner tests pass MODEL_DIR to a small model they train themselves.
    config["MODEL_DIR"] = str(tmp_path / "no-model")
    config.update(overrides)
    app = create_app(config)

    # Two routes that exist only in tests: one that crashes, one that accepts a form post.
    @app.get("/_test/crash")
    def _crash():
        raise RuntimeError("internal-detail-that-must-never-be-shown")

    @app.post("/_test/form")
    def _form():
        return "accepted"

    return app


@pytest.fixture()
def app(tmp_path):
    app = make_app(tmp_path)
    with app.app_context():
        _db.create_all()
        yield app
        _db.session.remove()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def make_user(app):
    def _make(email="user@example.com", role="user"):
        # Admins already have 2FA here, so the admin-area tests are not redirected to 2FA setup.
        user = User(name="Test User", email=email, password_hash="not-a-real-hash", role=role,
                    is_verified=True, totp_enabled=(role == "admin"))
        _db.session.add(user)
        _db.session.commit()
        return user
    return _make


def sign_in(app, client, user: User | str) -> None:
    """Put a valid Flask-Login session in the test client's cookie (as after a real sign-in)."""
    with app.test_request_context(environ_base=client.environ_base):  # same browser and IP as the client
        identifier = _create_identifier()  # browser + IP fingerprint used by "strong" protection
    with client.session_transaction() as session:
        session["_user_id"] = user if isinstance(user, str) else user.get_id()
        session["_fresh"] = True
        session["_id"] = identifier
        session["_signed_in_at"] = session["_last_seen"] = time.time()  # as start_session() does


def csrf_token(client, path: str) -> str:
    """Open a page and read its CSRF token, exactly like a browser would."""
    html = client.get(path).get_data(as_text=True)
    match = re.search(r'<input[^>]*name="csrf_token"[^>]*value="([^"]+)"', html)
    assert match, f"no CSRF token on {path}"
    return match.group(1)


def outbox(app) -> list:
    return app.extensions.setdefault("verilink_outbox", [])
