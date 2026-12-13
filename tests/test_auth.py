"""
Tests for secure sign-in (Step 6). Each test plays the part of a real user or an attacker
and checks the security requirement it is named after.

Run from the project folder:   python -m pytest
"""

from __future__ import annotations

import re
import time
from datetime import timedelta

import pyotp
import pytest
from sqlalchemy import func, select

from app.extensions import db
from app.models import AuditLog, AuthToken, RecoveryCode, Scan, User, utcnow
from app.security import breach, two_factor
from app.security.passwords import hash_password, password_problems, verify_password
from tests.conftest import csrf_token, make_app, outbox

PASSWORD = "violet harbor seventeen lanterns"
NEW_PASSWORD = "copper meadow whistles quietly"
EMAIL = "sara@example.com"
GENERIC_ERROR = "Incorrect email or password"


# ------------------------------------------------------------------ helpers
@pytest.fixture()
def web(tmp_path):
    """An app WITHOUT a long-lived app context, so every request starts fresh like on a real server."""
    app = make_app(tmp_path)
    with app.app_context():
        db.create_all()
    return app


def sign_up(app, client, name="Sara Ahmed", email=EMAIL, password=PASSWORD, website=""):
    data = {"csrf_token": csrf_token(client, "/auth/sign-up"), "name": name, "email": email,
            "password": password, "website": website}
    return client.post("/auth/sign-up", data=data, follow_redirects=True)


def last_link(app) -> str:
    body = outbox(app)[-1].get_content()
    return re.search(r"http://127\.0\.0\.1:5000(\S+)", body).group(1)


def register(app, client, **kwargs):
    sign_up(app, client, **kwargs)
    client.get(last_link(app))  # click the confirmation link


def sign_in(client, email=EMAIL, password=PASSWORD, next_page=None):
    url = "/auth/sign-in" + (f"?next={next_page}" if next_page else "")
    data = {"csrf_token": csrf_token(client, "/auth/sign-in"), "email": email, "password": password}
    return client.post(url, data=data)


def get_user(app, email=EMAIL) -> User | None:
    with app.app_context():
        user = db.session.scalar(select(User).where(User.email == email))
        if user is not None:
            db.session.expunge(user)
        return user


def is_signed_in(client) -> bool:
    return client.get("/auth/settings").status_code == 200


def enable_2fa(app, client, password=PASSWORD) -> tuple[str, list[str]]:
    page = client.get("/auth/settings/two-factor").get_data(as_text=True)
    secret = re.search(r'<code class="secret">([A-Z2-7 ]+)</code>', page).group(1).replace(" ", "")
    token = re.search(r'<input[^>]*name="csrf_token"[^>]*value="([^"]+)"', page).group(1)
    data = {"csrf_token": token, "setup_code": pyotp.TOTP(secret).now(), "setup_password": password}
    page = client.post("/auth/settings/two-factor", data=data).get_data(as_text=True)
    codes = re.findall(r"<li><code>([a-z2-9]{5}-[a-z2-9]{5})</code></li>", page)
    return secret, codes


def next_window_code(secret: str) -> str:
    """A code for the next 30-second window: still accepted, and newer than the one already used."""
    return pyotp.TOTP(secret).at(time.time() + 30)


# ------------------------------------------------------------------ passwords (SR-01, SR-02)
def test_passwords_are_stored_as_argon2id_with_owasp_settings(app):
    stored = hash_password(PASSWORD)
    assert stored.startswith("$argon2id$v=19$m=19456,t=2,p=1$")
    assert PASSWORD not in stored
    assert verify_password(stored, PASSWORD) and not verify_password(stored, PASSWORD + "x")
    assert hash_password(PASSWORD) != stored  # a new random salt every time


def test_pepper_is_needed_to_check_a_password(app):
    stored = hash_password(PASSWORD)
    app.config["PASSWORD_PEPPER"] = "a-completely-different-pepper-value-123456"
    assert not verify_password(stored, PASSWORD)  # a stolen database without the pepper is useless


@pytest.mark.parametrize("password, problem", [
    ("short phrase", "at least 15"),
    ("x" * 129, "at most 128"),
    ("passwordpassword", "too common"),
    ("aaaaaaaaaaaaaaaaaa", "too common"),
    ("abcabcabcabcabcabc", "too common"),
    ("abcdefghijklmnopq", "too common"),
    ("sara loves long walks", "name, your email"),
    ("my verilink password!", "name, your email"),
])
def test_password_rules(app, password, problem):
    problems = password_problems(password, email="sara@example.com", name="Sara Ahmed", check_breach=False)
    assert problems and problem in problems[0]


def test_good_long_passphrase_is_accepted_without_forced_symbols(app):
    assert password_problems(PASSWORD, email=EMAIL, name="Sara Ahmed", check_breach=False) == []


def test_leaked_password_check_sends_only_five_characters(app, monkeypatch):
    sent = []
    prefix, suffix = breach.fingerprint(PASSWORD)
    monkeypatch.setattr(breach, "fetch_range", lambda p: sent.append(p) or f"{suffix}:42\r\nABCDEF:0")
    app.config["HIBP_ENABLED"] = True
    problems = password_problems(PASSWORD, email=EMAIL, name="Sara Ahmed")
    assert sent == [prefix] and len(prefix) == 5  # k-anonymity: the password never leaves the server
    assert "data breach" in problems[0]


def test_padding_rows_and_unreachable_service_do_not_block(app, monkeypatch):
    _, suffix = breach.fingerprint(PASSWORD)
    monkeypatch.setattr(breach, "fetch_range", lambda p: f"{suffix}:0")  # padding row, not a real leak
    assert not breach.is_pwned(PASSWORD)
    monkeypatch.setattr(breach, "fetch_range", lambda p: None)          # service down
    assert not breach.is_pwned(PASSWORD)


# ------------------------------------------------------------------ create account (FR-10, SR-08)
def test_sign_up_sends_a_verification_link_and_blocks_sign_in_until_confirmed(web):
    client = web.test_client()
    page = sign_up(web, client).get_data(as_text=True)
    assert "Check your email" in page
    user = get_user(web)
    assert user is not None and not user.is_verified
    assert user.password_hash.startswith("$argon2id$")

    response = sign_in(client)
    assert response.status_code == 302 and "/auth/resend-verification" in response.headers["Location"]
    assert not is_signed_in(client)

    client.get(last_link(web))
    assert get_user(web).is_verified
    sign_in(client)
    assert is_signed_in(client)


def test_verification_link_works_only_once_and_expires(web):
    client = web.test_client()
    sign_up(web, client)
    link = last_link(web)
    client.get(link)
    second = client.get(link, follow_redirects=True).get_data(as_text=True)
    assert "not valid or has expired" in second

    sign_up(web, client, email="late@example.com", name="Late User")
    with web.app_context():
        db.session.execute(AuthToken.__table__.update().values(expires_at=utcnow() - timedelta(minutes=1)))
        db.session.commit()
    client.get(last_link(web))
    assert not get_user(web, "late@example.com").is_verified


def test_tokens_are_stored_only_as_hashes(web):
    client = web.test_client()
    sign_up(web, client)
    token = last_link(web).rsplit("/", 1)[1]
    with web.app_context():
        stored = db.session.scalar(select(AuthToken.token_hash))
    assert token not in stored and len(stored) == 64  # SHA-256 fingerprint only


def test_sign_up_with_existing_email_looks_the_same_and_warns_the_owner(web):
    client = web.test_client()
    register(web, client)
    before = len(outbox(web))
    page = sign_up(web, client, name="Someone Else").get_data(as_text=True)
    assert "Check your email" in page                     # identical page: no enumeration (SR-04)
    assert len(outbox(web)) == before + 1
    assert "already have an account" in outbox(web)[-1].get_content()
    with web.app_context():
        assert db.session.scalar(select(func.count(User.id))) == 1


def test_honeypot_blocks_bots_silently(web):
    client = web.test_client()
    page = sign_up(web, client, website="http://spam.example").get_data(as_text=True)
    assert "Check your email" in page
    assert get_user(web) is None and outbox(web) == []


def test_weak_password_is_refused_at_sign_up(web):
    client = web.test_client()
    page = sign_up(web, client, password="passwordpassword").get_data(as_text=True)
    assert "too common" in page and get_user(web) is None


# ------------------------------------------------------------------ sign in (FR-12, SR-03, SR-04)
def test_wrong_password_and_unknown_email_give_the_same_message(web):
    client = web.test_client()
    register(web, client)
    wrong_password = sign_in(client, password="wrong password but long").get_data(as_text=True)
    unknown_email = sign_in(client, email="nobody@example.com").get_data(as_text=True)
    assert GENERIC_ERROR in wrong_password and GENERIC_ERROR in unknown_email


def test_account_locks_after_five_failures_even_for_the_right_password(web):
    client = web.test_client()
    register(web, client)
    for _ in range(5):
        sign_in(client, password="definitely not the password")
    user = get_user(web)
    assert user.locked_until is not None and user.locked_until > utcnow()
    assert GENERIC_ERROR in sign_in(client).get_data(as_text=True)
    assert not is_signed_in(client)
    assert "locked" in outbox(web)[-1].get_content()        # the owner is told
    with web.app_context():
        assert db.session.scalar(select(AuditLog).where(AuditLog.action == "account_locked")) is not None

    with web.app_context():                                  # 15 minutes later...
        db.session.execute(User.__table__.update().values(locked_until=utcnow() - timedelta(seconds=1)))
        db.session.commit()
    sign_in(client)
    assert is_signed_in(client)


def test_sign_in_starts_a_new_session(web):
    client = web.test_client()
    register(web, client)
    with client.session_transaction() as session:
        session["planted_by_attacker"] = "x"                 # session fixation attempt
    sign_in(client)
    with client.session_transaction() as session:
        assert "planted_by_attacker" not in session


def test_next_page_must_be_on_verilink(web):
    client = web.test_client()
    register(web, client)
    response = sign_in(client, next_page="https://evil.example/login")
    assert response.headers["Location"] == "/dashboard"     # open redirect blocked (SR-12)
    client.post("/auth/sign-out", data={"csrf_token": csrf_token(client, "/")})
    response = sign_in(client, next_page="/auth/settings")
    assert response.headers["Location"] == "/auth/settings"


def test_sign_out_needs_post_with_csrf(web):
    client = web.test_client()
    register(web, client)
    sign_in(client)
    assert client.get("/auth/sign-out").status_code == 405
    assert client.post("/auth/sign-out").status_code == 400  # no CSRF token: a malicious page cannot sign you out
    client.post("/auth/sign-out", data={"csrf_token": csrf_token(client, "/")})
    assert not is_signed_in(client)


def test_idle_and_maximum_session_time(web):
    client = web.test_client()
    register(web, client)
    sign_in(client)
    with client.session_transaction() as session:
        session["_last_seen"] = time.time() - 31 * 60       # 31 minutes without activity
    assert not is_signed_in(client)

    sign_in(client)
    with client.session_transaction() as session:
        session["_signed_in_at"] = time.time() - 12 * 3600 - 5  # active, but signed in over 12 hours ago
    assert not is_signed_in(client)


def test_failed_sign_in_is_audited_without_the_password(web):
    client = web.test_client()
    register(web, client)
    sign_in(client, password="my secret guess 12345")
    with web.app_context():
        entry = db.session.scalar(select(AuditLog).where(AuditLog.action == "login_failed"))
        assert entry.user_id is not None and "my secret guess" not in (entry.details or "")


def test_sign_in_is_rate_limited(tmp_path):
    app = make_app(tmp_path, RATELIMIT_ENABLED=True)
    with app.app_context():
        db.create_all()
    client = app.test_client()
    codes = [sign_in(client, email="x@example.com", password="whatever whatever").status_code for _ in range(11)]
    assert codes[:10] == [200] * 10 and codes[10] == 429


# ------------------------------------------------------------------ 2FA (FR-13, SR-05)
def test_two_factor_full_flow(web):
    client = web.test_client()
    register(web, client)
    sign_in(client)
    secret, codes = enable_2fa(web, client)
    assert len(codes) == 8 and len(set(codes)) == 8
    assert "Two-factor authentication was turned on" in outbox(web)[-1].get_content()

    user = get_user(web)
    assert user.totp_enabled and secret not in user.totp_secret_enc  # stored encrypted
    with web.app_context():
        assert two_factor.decrypt_secret(user.totp_secret_enc) == secret
        stored = db.session.scalars(select(RecoveryCode.code_hash)).all()
    assert len(stored) == 8 and not set(codes) & set(stored)       # recovery codes stored as hashes only

    client.post("/auth/sign-out", data={"csrf_token": csrf_token(client, "/")})
    response = sign_in(client)
    assert response.headers["Location"] == "/auth/two-factor"
    assert not is_signed_in(client)                                  # password alone is not enough

    code = next_window_code(secret)
    client.post("/auth/two-factor", data={"csrf_token": csrf_token(client, "/auth/two-factor"), "code": code})
    assert is_signed_in(client)

    # The same code cannot be used again (replay protection).
    other = web.test_client()
    sign_in(other)
    page = other.post("/auth/two-factor", data={"csrf_token": csrf_token(other, "/auth/two-factor"), "code": code})
    assert "not correct" in page.get_data(as_text=True)


def test_recovery_code_works_once(web):
    client = web.test_client()
    register(web, client)
    sign_in(client)
    _, codes = enable_2fa(web, client)
    client.post("/auth/sign-out", data={"csrf_token": csrf_token(client, "/")})

    for attempt in range(2):
        sign_in(client)
        page = client.post("/auth/two-factor", data={"csrf_token": csrf_token(client, "/auth/two-factor"),
                                                     "code": codes[0].upper()}, follow_redirects=True)
        if attempt == 0:
            assert "7 left" in page.get_data(as_text=True)
            client.post("/auth/sign-out", data={"csrf_token": csrf_token(client, "/")})
        else:
            assert "not correct" in page.get_data(as_text=True)


def test_wrong_2fa_codes_count_toward_lockout(web):
    client = web.test_client()
    register(web, client)
    sign_in(client)
    enable_2fa(web, client)
    client.post("/auth/sign-out", data={"csrf_token": csrf_token(client, "/")})
    sign_in(client)
    for _ in range(5):
        client.post("/auth/two-factor", data={"csrf_token": csrf_token(client, "/auth/sign-in"), "code": "000000"})
    assert get_user(web).locked_until is not None


def test_admin_must_turn_on_2fa(web):
    runner = web.test_cli_runner()
    result = runner.invoke(args=["create-admin", "--name", "Site Admin", "--email", "admin@example.com"],
                           input=f"{PASSWORD}\n{PASSWORD}\n")
    assert result.exit_code == 0, result.output
    assert PASSWORD not in result.output                             # password never printed
    admin = get_user(web, "admin@example.com")
    assert admin.is_admin and admin.is_verified

    client = web.test_client()
    sign_in(client, email="admin@example.com")
    response = client.get("/admin/")
    assert response.status_code == 302 and response.headers["Location"] == "/auth/settings/two-factor"
    enable_2fa(web, client)
    assert client.get("/admin/").status_code == 200

    page = client.post("/auth/settings/two-factor/disable", follow_redirects=True,
                       data={"csrf_token": csrf_token(client, "/auth/settings"), "disable_password": PASSWORD,
                             "disable_code": "123456"}).get_data(as_text=True)
    assert "required for admins" in page and get_user(web, "admin@example.com").totp_enabled


def test_create_admin_refuses_weak_password(web):
    result = web.test_cli_runner().invoke(args=["create-admin", "--name", "Site Admin", "--email", "a@example.com"],
                                          input="short\nshort\n")
    assert result.exit_code != 0 and get_user(web, "a@example.com") is None


# ------------------------------------------------------------------ password reset (FR-14)
def test_reset_flow_signs_out_everywhere_and_link_works_once(web):
    victim_laptop, victim_phone = web.test_client(), web.test_client()
    register(web, victim_laptop)
    sign_in(victim_phone)
    assert is_signed_in(victim_phone)

    victim_laptop.post("/auth/forgot-password", data={"csrf_token": csrf_token(victim_laptop, "/auth/forgot-password"),
                                                      "email": EMAIL})
    link = last_link(web)
    assert victim_laptop.get(link).status_code == 200
    victim_laptop.post(link, data={"csrf_token": csrf_token(victim_laptop, link), "password": NEW_PASSWORD})

    assert not is_signed_in(victim_phone)                            # every session ended
    assert victim_laptop.get(link).status_code == 302                # link used up
    assert GENERIC_ERROR in sign_in(victim_laptop).get_data(as_text=True)  # old password gone
    sign_in(victim_laptop, password=NEW_PASSWORD)
    assert is_signed_in(victim_laptop)


def test_reset_link_expires_after_30_minutes(web):
    client = web.test_client()
    register(web, client)
    client.post("/auth/forgot-password", data={"csrf_token": csrf_token(client, "/auth/forgot-password"), "email": EMAIL})
    link = last_link(web)
    with web.app_context():
        token = db.session.scalar(select(AuthToken).where(AuthToken.purpose == "reset_password"))
        assert token.expires_at - token.created_at == timedelta(minutes=30)
        token.expires_at = utcnow() - timedelta(seconds=1)
        db.session.commit()
    assert client.get(link).status_code == 302


def test_forgot_password_gives_the_same_answer_for_unknown_emails(web):
    client = web.test_client()
    register(web, client)
    before = len(outbox(web))
    known = client.post("/auth/forgot-password", data={"csrf_token": csrf_token(client, "/auth/forgot-password"),
                                                       "email": EMAIL}).get_data(as_text=True)
    unknown = client.post("/auth/forgot-password", data={"csrf_token": csrf_token(client, "/auth/forgot-password"),
                                                         "email": "nobody@example.com"}).get_data(as_text=True)
    strip = lambda html: re.sub(r'value="[^"]+"', "", html)  # ignore the random CSRF and nonce values
    assert strip(known) == strip(unknown)
    assert len(outbox(web)) == before + 1


def test_reset_links_ignore_a_forged_host_header(web):
    client = web.test_client()
    register(web, client)
    forged = {"Host": "evil.example"}  # attacker sends the request with a fake Host header
    page = client.get("/auth/forgot-password", headers=forged).get_data(as_text=True)
    token = re.search(r'<input[^>]*name="csrf_token"[^>]*value="([^"]+)"', page).group(1)
    client.post("/auth/forgot-password", headers=forged, data={"csrf_token": token, "email": EMAIL})
    body = outbox(web)[-1].get_content()
    assert "http://127.0.0.1:5000/auth/reset-password/" in body and "evil.example" not in body


# ------------------------------------------------------------------ settings (FR-15, FR-16, FR-17)
def test_change_password_keeps_this_device_and_signs_out_the_others(web):
    laptop, phone = web.test_client(), web.test_client()
    register(web, laptop)
    sign_in(laptop)
    sign_in(phone)
    laptop.post("/auth/settings/password", data={"csrf_token": csrf_token(laptop, "/auth/settings"),
                                                 "current_password": PASSWORD, "new_password": NEW_PASSWORD})
    assert is_signed_in(laptop) and not is_signed_in(phone)
    assert "Your password was changed" in outbox(web)[-1].get_content()


def test_change_password_needs_the_current_password(web):
    client = web.test_client()
    register(web, client)
    sign_in(client)
    page = client.post("/auth/settings/password", follow_redirects=True,
                       data={"csrf_token": csrf_token(client, "/auth/settings"),
                             "current_password": "not my password at all", "new_password": NEW_PASSWORD})
    assert "was not correct" in page.get_data(as_text=True)
    with web.app_context():
        assert verify_password(get_user(web).password_hash, PASSWORD)


def test_log_out_of_all_devices(web):
    laptop, phone = web.test_client(), web.test_client()
    register(web, laptop)
    sign_in(laptop)
    sign_in(phone)
    laptop.post("/auth/settings/sign-out-everywhere", data={"csrf_token": csrf_token(laptop, "/auth/settings")})
    assert not is_signed_in(laptop) and not is_signed_in(phone)


def test_delete_account_needs_password_and_removes_all_data(web):
    client = web.test_client()
    register(web, client)
    sign_in(client)
    with web.app_context():
        user = db.session.scalar(select(User))
        db.session.add(Scan(user_id=user.id, url="https://example.com", domain="example.com", verdict="safe", risk_score=2))
        db.session.commit()

    client.post("/auth/settings/delete", data={"csrf_token": csrf_token(client, "/auth/settings"),
                                               "delete_password": "wrong password here!", "delete_confirm": "y"})
    assert get_user(web) is not None

    client.post("/auth/settings/delete", data={"csrf_token": csrf_token(client, "/auth/settings"),
                                               "delete_password": PASSWORD, "delete_confirm": "y"})
    assert get_user(web) is None and not is_signed_in(client)
    with web.app_context():
        assert db.session.scalar(select(func.count(Scan.id))) == 0
        assert db.session.scalar(select(AuditLog).where(AuditLog.action == "account_deleted")) is not None


def test_settings_needs_sign_in(web):
    response = web.test_client().get("/auth/settings")
    assert response.status_code == 302 and response.headers["Location"].startswith("/auth/sign-in?next=")


def test_sign_in_pages_are_never_cached(web):
    assert web.test_client().get("/auth/sign-in").headers["Cache-Control"] == "no-store"


def test_theme_is_saved_in_the_account(web):
    client = web.test_client()
    register(web, client)
    sign_in(client)
    token = csrf_token(client, "/auth/settings")
    assert client.post("/auth/settings/theme", json={"theme": "eyecare"}).status_code == 400  # no CSRF header
    assert client.post("/auth/settings/theme", json={"theme": "pink"}, headers={"X-CSRFToken": token}).status_code == 400
    assert client.post("/auth/settings/theme", json={"theme": "eyecare"}, headers={"X-CSRFToken": token}).status_code == 200
    assert get_user(web).theme == "eyecare"
    assert 'data-theme="eyecare"' in client.get("/").get_data(as_text=True)


# ------------------------------------------------------------------ Step 11: remaining 2FA and email flows
def test_turning_off_2fa_needs_the_password_and_a_code(web):
    client = web.test_client()
    register(web, client)
    sign_in(client)
    secret, _ = enable_2fa(web, client)
    token = csrf_token(client, "/auth/settings")
    client.post("/auth/settings/two-factor/disable",
                data={"csrf_token": token, "disable_password": PASSWORD, "disable_code": "000000"})
    assert get_user(web).totp_enabled                                  # a wrong code changes nothing
    client.post("/auth/settings/two-factor/disable",
                data={"csrf_token": token, "disable_password": PASSWORD, "disable_code": next_window_code(secret)})
    user = get_user(web)
    assert not user.totp_enabled and user.totp_secret_enc is None
    with web.app_context():
        assert db.session.scalar(select(func.count(RecoveryCode.id))) == 0
        assert db.session.scalar(select(func.count(AuditLog.id)).where(AuditLog.action == "2fa_disabled")) == 1
    assert "Two-factor authentication was turned off" in outbox(web)[-1].get_content()   # the owner is warned


def test_admins_cannot_turn_off_2fa(web):
    client = web.test_client()
    register(web, client)
    with web.app_context():
        user = db.session.scalar(select(User).where(User.email == EMAIL))
        user.role = "admin"
        db.session.commit()
    sign_in(client)
    secret, _ = enable_2fa(web, client)
    client.post("/auth/settings/two-factor/disable", data={"csrf_token": csrf_token(client, "/auth/settings"),
                "disable_password": PASSWORD, "disable_code": next_window_code(secret)})
    assert get_user(web).totp_enabled


def test_new_recovery_codes_replace_the_old_ones(web):
    client = web.test_client()
    register(web, client)
    sign_in(client)
    _, old_codes = enable_2fa(web, client)
    page = client.post("/auth/settings/recovery-codes", data={"csrf_token": csrf_token(client, "/auth/settings"),
                       "codes_password": PASSWORD}).get_data(as_text=True)
    new_codes = re.findall(r"<li><code>([a-z2-9]{5}-[a-z2-9]{5})</code></li>", page)
    assert len(new_codes) == 8 and not set(new_codes) & set(old_codes)
    with web.app_context():
        assert db.session.scalar(select(func.count(RecoveryCode.id))) == 8
    assert "New recovery codes were created" in outbox(web)[-1].get_content()


def test_resend_verification_gives_the_same_answer_for_every_email(web):
    client = web.test_client()
    sign_up(web, client)
    sent_before = len(outbox(web))
    answers = []
    for email in (EMAIL, "nobody@example.com"):
        page = client.post("/auth/resend-verification", data={"csrf_token": csrf_token(client, "/auth/resend-verification"),
                                                              "email": email})
        answers.append(page.get_data(as_text=True))
    assert answers[0] == answers[1]                                      # no hint about which emails exist
    assert len(outbox(web)) == sent_before + 1                          # but only the real account gets a link
