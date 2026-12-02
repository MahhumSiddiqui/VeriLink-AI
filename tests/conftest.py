"""
Shared test setup. Every test gets a brand-new app with random throw-away secrets and its
own temporary database, so tests never touch real secrets or real user data, and CI needs
no secrets at all.
"""

from __future__ import annotations

import pytest
from flask_login.utils import _create_identifier

from app import create_app
from app.config import testing_config
from app.extensions import db as _db
from app.models import User


def make_app(tmp_path, **overrides):
    config = testing_config("sqlite:///" + (tmp_path / "test.db").as_posix())  # forward slashes work on Windows too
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
        user = User(name="Test User", email=email, password_hash="not-a-real-hash", role=role)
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
