"""
Security test cases (Step 11): the abuse cases AC-01 to AC-16 from docs/requirements.md, tested as a whole.

Many tests walk through EVERY route of the app, so a page added later can never skip
CSRF protection, sign-in or the admin check by accident (deny by default).

Run from the project folder:   python -m pytest
"""

from __future__ import annotations

import io
import json
import logging
import re
import smtplib
from urllib.error import HTTPError, URLError

import pytest
from flask import g
from sqlalchemy import func, select

from app.assistant import llm_client
from app.assistant.llm_client import AssistantUnavailable
from app.email import send_email
from app.extensions import db
from app.models import Report, Scan, User
from app.security import breach
from tests.conftest import csrf_token, sign_in

# Pages anyone may open without signing in. Every other page must ask for sign-in or refuse.
PUBLIC = {"main.index", "main.privacy", "main.terms", "main.health", "static", "auth.sign_in", "auth.sign_up",
          "auth.forgot_password", "auth.resend_verification", "auth.reset_password", "auth.verify_email"}
SAMPLE_VALUES = {"public_id": "abc123", "entry_id": "1", "token": "x" * 43, "filename": "css/style.css"}


def routes(app, method: str) -> list[tuple[str, str]]:
    """(url, endpoint) for every route that accepts `method`, with sample values for the variable parts."""
    found = []
    for rule in app.url_map.iter_rules():
        if method not in rule.methods or rule.rule.startswith("/_test"):
            continue
        url = re.sub(r"<(?:[a-z]+:)?([a-z_]+)>", lambda m: SAMPLE_VALUES[m.group(1)], rule.rule)
        found.append((url, rule.endpoint))
    return sorted(found)


def add_user(email="sara@example.com", role="user", name="Sara Ahmed") -> User:
    user = User(name=name, email=email, password_hash="x", role=role, is_verified=True, totp_enabled=(role == "admin"))
    db.session.add(user)
    db.session.commit()
    return user


def add_scan(user, url="https://example.com/private-page") -> Scan:
    scan = Scan(user_id=user.id, url=url, domain="example.com", verdict="safe", risk_score=3, reasons="[]")
    db.session.add(scan)
    db.session.commit()
    return scan


# ------------------------------------------------------------------ AC-10: CSRF (SR-11)
@pytest.mark.parametrize("who", ["guest", "user", "admin"])
def test_every_state_changing_route_needs_a_csrf_token(app, client, who):
    if who != "guest":
        sign_in(app, client, add_user(role=who, email=f"{who}@example.com"))
    for url, endpoint in routes(app, "POST"):
        response = client.post(url, data={"anything": "x"})
        assert response.status_code == 400, f"{endpoint} accepted a POST without a CSRF token ({who})"
        json_response = client.post(url, json={"message": "hi"}, headers={"Accept": "application/json"})
        assert json_response.status_code == 400, f"{endpoint} accepted JSON without a CSRF token ({who})"


# ------------------------------------------------------------------ AC-09: access control (SR-09, SR-10)
def test_no_page_is_public_by_accident(client, app):
    for url, endpoint in routes(app, "GET"):
        response = client.get(url)
        if endpoint in PUBLIC:
            assert response.status_code in (200, 302, 404), endpoint
            continue
        assert response.status_code in (302, 401, 403), f"{endpoint} is open to guests"
        if response.status_code == 302:
            assert response.headers["Location"].startswith("/auth/sign-in"), endpoint


def test_every_admin_route_refuses_normal_users(app, client):
    sign_in(app, client, add_user())
    token = csrf_token(client, "/dashboard")
    admin_routes = [(url, endpoint) for method in ("GET", "POST") for url, endpoint in routes(app, method)
                    if endpoint.startswith("admin.")]
    assert len(admin_routes) >= 12
    for url, endpoint in admin_routes:
        response = client.get(url) if (url, endpoint) in routes(app, "GET") else client.post(url, data={"csrf_token": token})
        assert response.status_code == 403, f"{endpoint} let a normal user in"


def test_another_users_scan_cannot_be_opened_changed_or_exported(app, client):    # AC-08 (IDOR)
    owner, other = add_user(), add_user("ali@example.com", name="Ali Raza")
    scan = add_scan(owner)
    sign_in(app, client, other)
    token = csrf_token(client, "/dashboard")
    assert client.get(f"/scan/{scan.public_id}").status_code == 404
    assert client.post(f"/scan/{scan.public_id}/delete", data={"csrf_token": token}).status_code == 404
    assert client.post(f"/scan/{scan.public_id}/report", data={"csrf_token": token, "suggested_label": "fake"}).status_code == 404
    assert "private-page" not in client.get("/history/export.csv").get_data(as_text=True)
    assert db.session.get(Scan, scan.id) is not None and db.session.scalar(select(func.count(Report.id))) == 0


# ------------------------------------------------------------------ AC-07: SQL injection (SR-16)
PAYLOADS = ["' OR '1'='1", '" OR 1=1 --', "'; DROP TABLE users; --", "%' UNION SELECT email, password_hash FROM users --",
            "\\", "%", "_"]


@pytest.mark.parametrize("payload", PAYLOADS)
def test_sql_injection_in_search_boxes_is_harmless(app, client, payload):
    victim, attacker = add_user(), add_user("ali@example.com", name="Ali Raza")
    add_scan(victim, "https://victim-secret.example.com/")
    sign_in(app, client, attacker)
    page = client.get("/history", query_string={"q": payload})
    assert page.status_code == 200 and "victim-secret" not in page.get_data(as_text=True)
    assert db.session.scalar(select(func.count(User.id))) == 2          # the users table is still there

    admin_client = app.test_client()
    sign_in(app, admin_client, add_user("admin@example.com", role="admin", name="Admin"))
    g.pop("_login_user", None)  # the test app context is shared: forget the first browser's user
    for path, field in [("/admin/users", "q"), ("/admin/scans", "q"), ("/admin/lists", "q"), ("/admin/audit", "user")]:
        response = admin_client.get(path, query_string={field: payload})
        assert response.status_code == 200, path                       # treated as plain text, never as SQL
    assert db.session.scalar(select(func.count(User.id))) == 3


# ------------------------------------------------------------------ AC-06: XSS (SR-15)
def test_scripts_in_names_and_links_are_shown_as_text(app, client):
    user = add_user(name='<script>alert("name")</script>')
    add_scan(user, 'https://example.com/"><script>alert("link")</script>')
    sign_in(app, client, user)
    for path in ("/dashboard", "/history"):
        page = client.get(path).get_data(as_text=True)
        assert "<script>alert(" not in page and "&lt;script&gt;alert(" in page


@pytest.mark.parametrize("path", ["/", "/auth/sign-in", "/auth/sign-up", "/privacy", "/no-such-page"])
def test_csp_allows_no_inline_scripts_and_pages_have_none(client, path):
    response = client.get(path)
    csp = response.headers["Content-Security-Policy"]
    script_src = re.search(r"script-src ([^;]*)", csp).group(1)
    assert "'unsafe-inline'" not in script_src and "'unsafe-eval'" not in script_src and "*" not in script_src
    assert "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
    page = response.get_data(as_text=True)
    assert all("src=" in tag for tag in re.findall(r"<script[^>]*>", page))   # every script is a file from our server
    assert not re.search(r"\son[a-z]+=", page)                                # no inline event handlers


# ------------------------------------------------------------------ SR-21, SR-22: headers and methods
def test_security_headers_on_every_public_page(client, app):
    for url, endpoint in routes(app, "GET"):
        if endpoint not in PUBLIC or endpoint == "static":
            continue
        headers = client.get(url).headers
        assert headers["X-Content-Type-Options"] == "nosniff", endpoint
        assert headers["X-Frame-Options"] == "DENY", endpoint
        assert headers["Referrer-Policy"] == "no-referrer", endpoint
        assert "camera=()" in headers["Permissions-Policy"], endpoint
        assert "Content-Security-Policy" in headers, endpoint


@pytest.mark.parametrize("method", ["PUT", "DELETE", "PATCH", "TRACE"])
def test_unsafe_http_methods_are_refused(client, method):
    for path in ("/", "/scan", "/auth/sign-in"):
        assert client.open(path, method=method).status_code == 405


# ------------------------------------------------------------------ SR-02: leaked-password check (k-anonymity)
def test_only_five_characters_of_the_password_hash_leave_the_server(app, monkeypatch):
    seen = {}
    prefix, suffix = breach.fingerprint("correct horse battery staple")

    class Reply(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(request, timeout):
        seen["url"], seen["padding"] = request.full_url, request.get_header("Add-padding")
        return Reply(f"0000000000000000000000000000000000A:0\r\n{suffix}:42\r\n".encode())

    monkeypatch.setattr(breach, "urlopen", fake_urlopen)
    assert breach.is_pwned("correct horse battery staple") is True
    assert seen["url"] == breach.API_URL + prefix and len(prefix) == 5 and seen["padding"] == "true"
    assert "correct" not in seen["url"] and suffix not in seen["url"]


def test_padding_rows_never_count_and_an_outage_does_not_block_sign_up(app, monkeypatch, caplog):
    _, suffix = breach.fingerprint("another long pass phrase")
    monkeypatch.setattr(breach, "fetch_range", lambda prefix: f"{suffix}:0")
    assert breach.is_pwned("another long pass phrase") is False

    def offline(request, timeout):
        raise URLError("no network")

    monkeypatch.undo()
    monkeypatch.setattr(breach, "urlopen", offline)
    with caplog.at_level(logging.WARNING):
        assert breach.is_pwned("another long pass phrase") is False
    assert "unreachable" in caplog.text


# ------------------------------------------------------------------ email (STARTTLS, no secrets in logs)
class FakeSMTP:
    instances = []

    def __init__(self, host, port, timeout):
        self.host, self.port, self.calls = host, port, []
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def starttls(self, context):
        self.calls.append(("starttls", context.verify_mode))

    def login(self, user, password):
        self.calls.append(("login", user))

    def send_message(self, message):
        self.calls.append(("send", message["To"]))


def test_email_is_sent_over_an_encrypted_checked_connection(app, monkeypatch):
    import ssl
    app.config.update(TESTING=False, MAIL_SERVER="smtp-relay.example.com", MAIL_PORT=587,
                      MAIL_USERNAME="user@example.com", MAIL_PASSWORD="not-a-real-password")
    FakeSMTP.instances.clear()
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    with app.test_request_context():
        assert send_email("sara@example.com", "Test", "alert", name="Sara", event="test", time="now") is True
    calls = FakeSMTP.instances[0].calls
    assert calls[0] == ("starttls", ssl.CERT_REQUIRED) and calls[1][0] == "login" and calls[2] == ("send", "sara@example.com")


def test_email_problems_never_crash_the_request(app, monkeypatch, caplog):
    class BrokenSMTP(FakeSMTP):
        def login(self, user, password):
            raise smtplib.SMTPAuthenticationError(535, b"bad credentials")

    app.config.update(TESTING=False, MAIL_SERVER="smtp-relay.example.com", MAIL_PORT=587,
                      MAIL_USERNAME="user@example.com", MAIL_PASSWORD="not-a-real-password")
    monkeypatch.setattr(smtplib, "SMTP", BrokenSMTP)
    with app.test_request_context():
        assert send_email("sara@example.com", "Test", "alert", name="Sara", event="test", time="now") is False
        app.config.update(MAIL_SERVER="", APP_ENV="production")
        assert send_email("sara@example.com", "Test", "alert", name="Sara", event="test", time="now") is False
        app.config.update(APP_ENV="development")
        with caplog.at_level(logging.WARNING):
            assert send_email("sara@example.com", "Test", "alert", name="Sara", event="test", time="now") is True
    assert "not-a-real-password" not in caplog.text


# ------------------------------------------------------------------ AI client: failures are safe (LLM10)
def test_ai_client_failures_become_safe_messages(monkeypatch):
    with pytest.raises(AssistantUnavailable, match="unknown provider"):
        llm_client.complete([], "somewhere-else", "key")

    def offline(request, timeout):
        raise URLError("no network")
    monkeypatch.setattr(llm_client, "urlopen", offline)
    with pytest.raises(AssistantUnavailable, match=r"could not be reached \(URLError\)"):
        llm_client.complete([], "groq", "gsk_example")

    def server_error(request, timeout):
        raise HTTPError(request.full_url, 500, "Server Error", {}, None)
    monkeypatch.setattr(llm_client, "urlopen", server_error)
    with pytest.raises(AssistantUnavailable, match="answered 500"):
        llm_client.complete([], "groq", "gsk_example")


@pytest.mark.parametrize("body, problem", [(b'{"choices": []}', "unexpected reply format"),
                                           (b'{"choices": [{"message": {"content": "   "}}]}', "empty reply")])
def test_ai_client_refuses_strange_replies(monkeypatch, body, problem):
    class Reply(io.BytesIO):
        status = 200
        headers = {"Content-Type": "application/json"}

        def geturl(self):
            return "https://api.groq.com/openai/v1/chat/completions"

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(llm_client, "urlopen", lambda request, timeout: Reply(body))
    with pytest.raises(AssistantUnavailable, match=problem):
        llm_client.complete([], "groq", "gsk_example")
    good = json.dumps({"choices": [{"message": {"content": "Phishing tricks people."}}]}).encode()
    monkeypatch.setattr(llm_client, "urlopen", lambda request, timeout: Reply(good))
    assert llm_client.complete([], "groq", "gsk_example") == "Phishing tricks people."
