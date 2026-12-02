"""
Tests for the backend core (Step 5): configuration, security headers, safe errors,
database, access control, sessions, audit logging and the secrets generator.

Run from the project folder:   python -m pytest
"""

from __future__ import annotations

import base64
import json
import os
import stat
from datetime import timedelta
from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from flask_migrate import upgrade
from sqlalchemy import inspect, select, text

from app.config import PROJECT_ROOT, ConfigError, build_config, load_secrets
from app.extensions import db
from app.models import ALL_TABLES, AuditLog, Scan, User, utcnow
from app.security.audit import clean_details, log_event, purge_old_entries
from tests.conftest import make_app, sign_in


# ---------------------------------------------------------------- configuration (SR-19)
def write_env(path: Path, **values) -> Path:
    path.write_text("".join(f"{k}={v}\n" for k, v in values.items()), encoding="utf-8")
    return path


STRONG = "x" * 40
FERNET = base64.urlsafe_b64encode(bytes(range(32))).decode()  # a valid Fernet key format for tests


def test_refuses_to_start_without_secrets_file(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_secrets(tmp_path / "missing.env")


def test_refuses_missing_secret(tmp_path):
    env = write_env(tmp_path / ".env", SECRET_KEY=STRONG, PASSWORD_PEPPER=STRONG)
    with pytest.raises(ConfigError, match="FERNET_KEY"):
        load_secrets(env)


def test_refuses_short_secret(tmp_path):
    env = write_env(tmp_path / ".env", SECRET_KEY="short", PASSWORD_PEPPER=STRONG, FERNET_KEY=FERNET)
    with pytest.raises(ConfigError, match="too short"):
        load_secrets(env)


def test_refuses_invalid_fernet_key(tmp_path):
    env = write_env(tmp_path / ".env", SECRET_KEY=STRONG, PASSWORD_PEPPER=STRONG, FERNET_KEY=STRONG)
    with pytest.raises(ConfigError, match="FERNET_KEY is not a valid key"):
        load_secrets(env)


def test_production_requires_https_base_url():
    with pytest.raises(ConfigError, match="https"):
        build_config({"SECRET_KEY": STRONG, "PASSWORD_PEPPER": STRONG, "FERNET_KEY": FERNET,
                      "APP_ENV": "production", "APP_BASE_URL": "http://verilink.example"})


def test_refuses_unknown_environment():
    with pytest.raises(ConfigError):
        build_config({"SECRET_KEY": STRONG, "PASSWORD_PEPPER": STRONG, "FERNET_KEY": STRONG, "APP_ENV": "debug"})


def test_secrets_are_not_copied_into_environment(tmp_path):
    env = write_env(tmp_path / ".env", SECRET_KEY=STRONG, PASSWORD_PEPPER=STRONG, FERNET_KEY=FERNET)
    load_secrets(env)
    assert os.environ.get("PASSWORD_PEPPER") != STRONG


def test_relative_sqlite_path_is_inside_the_project():
    config = build_config({"SECRET_KEY": STRONG, "PASSWORD_PEPPER": STRONG, "FERNET_KEY": STRONG,
                           "DATABASE_URL": "sqlite:///instance/verilink.db"})
    assert config["SQLALCHEMY_DATABASE_URI"] == "sqlite:///" + (PROJECT_ROOT / "instance" / "verilink.db").as_posix()


def test_production_cookies_are_locked_down():
    config = build_config({"SECRET_KEY": STRONG, "PASSWORD_PEPPER": STRONG, "FERNET_KEY": FERNET,
                           "APP_ENV": "production", "APP_BASE_URL": "https://verilink.example"})
    assert config["TRUSTED_HOSTS"] == ["verilink.example"]  # forged Host headers are refused
    assert config["SESSION_COOKIE_SECURE"] and config["SESSION_COOKIE_HTTPONLY"]
    assert config["SESSION_COOKIE_NAME"].startswith("__Host-")
    assert config["SESSION_COOKIE_SAMESITE"] == "Lax"
    assert config["DEBUG"] is False


# ---------------------------------------------------------------- security headers (SR-15, SR-21)
def test_security_headers_on_every_page(client):
    for path in ("/", "/health", "/does-not-exist"):
        headers = client.get(path).headers
        csp = headers["Content-Security-Policy"]
        assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
        assert "unsafe-inline" not in csp
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert headers["X-Frame-Options"] == "DENY"
        assert headers["Referrer-Policy"] == "no-referrer"
        assert "camera=()" in headers["Permissions-Policy"]
        assert headers["Cross-Origin-Opener-Policy"] == "same-origin"


def test_csp_nonce_is_new_for_every_request(client):
    first = client.get("/").headers["Content-Security-Policy"]
    second = client.get("/").headers["Content-Security-Policy"]
    assert "'nonce-" in first and first != second


def test_hsts_only_in_production(tmp_path, client):
    assert "Strict-Transport-Security" not in client.get("/").headers
    prod = make_app(tmp_path, APP_ENV="production", HSTS_ENABLED=True)
    with prod.app_context():
        db.create_all()
    response = prod.test_client().get("/", base_url="https://localhost")
    assert response.headers["Strict-Transport-Security"].startswith("max-age=31536000")


# ---------------------------------------------------------------- safe errors (SR-22, OWASP A10)
def test_404_shows_friendly_page(client):
    response = client.get("/no-such-page")
    assert response.status_code == 404
    assert b"Page not found" in response.data


def test_500_hides_internal_details(client):
    response = client.get("/_test/crash")
    assert response.status_code == 500
    assert b"internal-detail-that-must-never-be-shown" not in response.data
    assert b"Traceback" not in response.data
    assert b"Something went wrong" in response.data


def test_405_keeps_allow_header(client):
    response = client.post("/health")
    assert response.status_code == 405
    assert "GET" in response.headers["Allow"]


def test_errors_answer_in_json_when_asked(client):
    response = client.get("/no-such-page", headers={"Accept": "application/json"})
    assert response.status_code == 404 and response.get_json()["error"] == "Page not found"


def test_post_without_csrf_token_is_rejected(client):
    response = client.post("/_test/form", data={"name": "x"})
    assert response.status_code == 400
    assert b"Form expired" in response.data


def test_oversized_request_is_rejected(client):
    response = client.post("/_test/form", data={"big": "a" * (70 * 1024)})
    assert response.status_code == 413


# ---------------------------------------------------------------- pages
def test_home_page_and_theme_cookie(client):
    response = client.get("/")
    assert response.status_code == 200 and b"Verify before you click" in response.data
    assert b"data-theme=" not in response.data.split(b">", 2)[1]  # first visit follows the device
    client.set_cookie("verilink_theme", "eyecare")
    assert b'data-theme="eyecare"' in client.get("/").data


def test_unknown_theme_value_is_ignored(client):
    client.set_cookie("verilink_theme", '"><script>alert(1)</script>')
    body = client.get("/").data
    assert b"<script>alert(1)</script>" not in body


def test_health_check(client):
    response = client.get("/health")
    assert response.status_code == 200 and response.get_json() == {"status": "ok"}


# ---------------------------------------------------------------- database
def test_all_nine_tables_exist(app):
    assert set(ALL_TABLES) <= set(inspect(db.engine).get_table_names())
    assert len(ALL_TABLES) == 9


def test_sqlite_foreign_keys_are_on(app):
    assert db.session.execute(text("PRAGMA foreign_keys")).scalar() == 1


def test_deleting_a_user_deletes_their_scans_but_keeps_audit_entries(app, make_user):
    user = make_user()
    db.session.add(Scan(user_id=user.id, url="https://example.com", domain="example.com",
                        verdict="safe", risk_score=3))
    db.session.add(AuditLog(user_id=user.id, action="login_success"))
    db.session.commit()
    db.session.delete(user)
    db.session.commit()
    assert db.session.scalar(select(Scan)) is None
    entry = db.session.scalar(select(AuditLog))
    assert entry is not None and entry.user_id is None


def test_database_refuses_impossible_values(app, make_user):
    user = make_user()
    db.session.add(Scan(user_id=user.id, url="https://x.com", domain="x.com", verdict="safe", risk_score=150))
    with pytest.raises(Exception):
        db.session.commit()
    db.session.rollback()


def test_public_ids_are_random_and_not_sequential(app, make_user):
    a, b = make_user("a@example.com"), make_user("b@example.com")
    assert len(a.public_id) >= 20 and a.public_id != b.public_id


def test_migration_matches_the_models(tmp_path):
    """The migration files must build exactly the tables the code expects (no drift)."""
    app = make_app(tmp_path)
    with app.app_context():
        upgrade(directory=str(PROJECT_ROOT / "migrations"))
        with db.engine.connect() as connection:
            differences = compare_metadata(MigrationContext.configure(connection), db.metadata)
        assert differences == []


# ---------------------------------------------------------------- access control (SR-09, OWASP A01)
def test_admin_area_denied_to_visitors(client):
    assert client.get("/admin/").status_code == 403


def test_admin_area_denied_to_normal_users(app, client, make_user):
    sign_in(app, client, make_user())
    assert client.get("/admin/").status_code == 403


def test_admin_area_allowed_for_admins(app, client, make_user):
    sign_in(app, client, make_user("admin@example.com", role="admin"))
    assert client.get("/admin/").status_code == 200


def test_signed_in_pages_are_not_cached(app, client, make_user):
    sign_in(app, client, make_user("admin@example.com", role="admin"))
    assert client.get("/admin/").headers["Cache-Control"] == "no-store"


def test_rotating_session_token_signs_out_everywhere(tmp_path):
    # Own app with no shared app context, so every request starts fresh exactly like on the server.
    app = make_app(tmp_path)
    with app.app_context():
        db.create_all()
        admin = User(name="Admin", email="admin@example.com", password_hash="x", role="admin", totp_enabled=True)
        db.session.add(admin)
        db.session.commit()
        old_token = admin.get_id()
    client = app.test_client()
    sign_in(app, client, old_token)
    assert client.get("/admin/").status_code == 200
    with app.app_context():
        admin = db.session.scalar(select(User).where(User.email == "admin@example.com"))
        admin.rotate_session_token()  # "log out of all devices" / password change
        db.session.commit()
    assert client.get("/admin/").status_code == 403


def test_session_from_another_browser_is_rejected(app, client, make_user):
    sign_in(app, client, make_user("admin@example.com", role="admin"))
    response = client.get("/admin/", headers={"User-Agent": "A different browser"})
    assert response.status_code == 403  # "strong" session protection dropped the stolen session


def test_deactivated_user_is_not_signed_in(app, client, make_user):
    admin = make_user("admin@example.com", role="admin")
    admin.active = False
    db.session.commit()
    sign_in(app, client, admin)
    assert client.get("/admin/").status_code == 403


# ---------------------------------------------------------------- audit log (SR-23)
def test_audit_log_never_stores_secrets(app, make_user):
    user = make_user()
    with app.test_request_context(environ_base={"REMOTE_ADDR": "203.0.113.7"}):
        log_event("password_reset_requested", user,
                  {"password": "p", "reset_token": "t", "totp_code": "1", "api_key": "k", "email_domain": "example.com"})
    entry = db.session.scalar(select(AuditLog))
    assert entry.ip_address == "203.0.113.7" and entry.user_id == user.id
    assert json.loads(entry.details) == {"email_domain": "example.com"}


def test_clean_details_handles_empty_input():
    assert clean_details(None) == {}


def test_old_audit_entries_are_purged(app):
    db.session.add_all([AuditLog(action="old", created_at=utcnow() - timedelta(days=91)),
                        AuditLog(action="new")])
    db.session.commit()
    assert purge_old_entries() == 1
    assert [e.action for e in db.session.scalars(select(AuditLog))] == ["new"]


# ---------------------------------------------------------------- secrets generator (SR-19)
def test_secrets_generator_creates_private_file_and_never_prints_values(tmp_path, monkeypatch, capsys):
    from scripts import generate_secrets

    monkeypatch.setattr(generate_secrets, "PROJECT_ROOT", tmp_path / "project")  # temp files may sit inside the real project
    target = tmp_path / "secrets" / ".env"
    monkeypatch.setenv("VERILINK_ENV_FILE", str(target))
    assert generate_secrets.main() == 0
    values = load_secrets(target)
    output = capsys.readouterr().out
    for key in ("SECRET_KEY", "PASSWORD_PEPPER", "FERNET_KEY"):
        assert values[key] not in output
    if os.name != "nt":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600

    assert generate_secrets.main() == 0  # running again must not change existing secrets
    assert load_secrets(target) == values


def test_secrets_generator_refuses_project_folder(monkeypatch):
    from scripts import generate_secrets

    monkeypatch.setenv("VERILINK_ENV_FILE", str(PROJECT_ROOT / ".env"))
    assert generate_secrets.main() == 1
    assert not (PROJECT_ROOT / ".env").exists()


def test_secrets_generator_fills_empty_keys_but_keeps_existing_values(tmp_path, monkeypatch):
    from scripts import generate_secrets

    monkeypatch.setattr(generate_secrets, "PROJECT_ROOT", tmp_path / "project")
    target = tmp_path / ".env"
    target.write_text(f"APP_ENV=development\nSECRET_KEY={STRONG}\nPASSWORD_PEPPER=\nGROQ_MODEL=x\n", encoding="utf-8")
    monkeypatch.setenv("VERILINK_ENV_FILE", str(target))
    generate_secrets.main()
    values = load_secrets(target)
    assert values["SECRET_KEY"] == STRONG                      # existing secret kept
    assert len(values["PASSWORD_PEPPER"]) >= 32               # empty one filled
    assert values["GROQ_MODEL"] == "x" and "FERNET_KEY" in values
    assert target.read_text(encoding="utf-8").count("PASSWORD_PEPPER=") == 1


def test_fernet_key_has_the_right_format(tmp_path, monkeypatch):
    import base64

    from scripts import generate_secrets

    monkeypatch.setattr(generate_secrets, "PROJECT_ROOT", tmp_path / "project")
    target = tmp_path / ".env"
    monkeypatch.setenv("VERILINK_ENV_FILE", str(target))
    generate_secrets.main()
    key = load_secrets(target)["FERNET_KEY"]
    assert len(base64.urlsafe_b64decode(key)) == 32  # Fernet needs 32 random bytes, URL-safe base64
