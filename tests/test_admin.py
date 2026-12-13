"""
Tests for the admin panel (Step 9): access control, dashboard, users, reports, lists and audit log.
No model file is needed: the dashboard only reads the model card (plain JSON).

Run from the project folder:   python -m pytest
"""

from __future__ import annotations

import csv
import io
import json
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.extensions import db
from app.models import AssistantUsage, AuditLog, DomainList, Report, Scan, User, utcnow
from tests.conftest import csrf_token, make_app, sign_in

PAGES = ["/admin/", "/admin/users", "/admin/scans", "/admin/scans?tab=reports", "/admin/lists", "/admin/audit",
         "/admin/reports/export.csv"]


@pytest.fixture()
def web(tmp_path):
    folder = tmp_path / "model"
    folder.mkdir()
    card = {"version": "1.0.0", "algorithm": "Logistic Regression", "sha256": "ab" * 32, "trained_at": "2026-12-02 09:06 UTC",
            "thresholds": {"suspicious_from": 0.2, "fake_from": 0.79}, "data": {"final_rows": 242303},
            "test_metrics": {"overall": {"accuracy": 0.9022, "precision": 0.9761, "recall": 0.7869, "f1": 0.8714,
                                         "roc_auc": 0.9445, "false_positive_rate": 0.014},
                             "hannousse": {"accuracy": 0.9423, "recall": 0.9358, "false_positive_rate": 0.0514}},
            "test_bands": {"legitimate": {"Safe": 0.8451, "Suspicious": 0.1529, "Fake": 0.002},
                           "phishing": {"Safe": 0.1147, "Suspicious": 0.1906, "Fake": 0.6947}}}
    (folder / "model_card.json").write_text(json.dumps(card), encoding="utf-8")
    app = make_app(tmp_path, MODEL_DIR=str(folder))
    with app.app_context():
        db.create_all()
    return app


def add_user(app, email, role="user", **extra) -> str:
    with app.app_context():
        user = User(name=email.split("@")[0].title(), email=email, password_hash="x", role=role, is_verified=True,
                    totp_enabled=(role == "admin"), **extra)
        db.session.add(user)
        db.session.commit()
        return user.public_id


def get_user(app, email) -> User:
    with app.app_context():
        user = db.session.scalar(select(User).where(User.email == email))
        db.session.expunge(user)
        return user


def client_for(app, email):
    client = app.test_client()
    sign_in(app, client, get_user(app, email).get_id())
    return client


@pytest.fixture()
def admin(web):
    add_user(web, "admin@example.com", role="admin")
    return client_for(web, "admin@example.com")


def post(client, url, data=None, token_page="/admin/"):
    return client.post(url, data={"csrf_token": csrf_token(client, token_page), **(data or {})})


def events(app, action) -> list[dict]:
    with app.app_context():
        rows = db.session.scalars(select(AuditLog).where(AuditLog.action == action)).all()
        return [json.loads(row.details or "{}") for row in rows]


def add_report(app, owner, url="http://login.evil-site.xyz/verify", verdict="safe", suggested="fake", comment=None):
    with app.app_context():
        user = db.session.scalar(select(User).where(User.email == owner))
        scan = Scan(user_id=user.id, url=url, domain="evil-site.xyz", verdict=verdict, risk_score=10, reasons="[]")
        db.session.add(scan)
        db.session.flush()
        report = Report(scan_id=scan.id, user_id=user.id, suggested_label=suggested, comment=comment)
        db.session.add(report)
        db.session.commit()
        return report.public_id


def report_row(app, public_id) -> Report:
    with app.app_context():
        report = db.session.scalar(select(Report).where(Report.public_id == public_id))
        db.session.expunge(report)
        return report


def list_entry(app, domain):
    with app.app_context():
        return db.session.scalar(select(DomainList.list_type).where(DomainList.domain == domain))


# ------------------------------------------------------------------ access control (SR-09, AC-09)
@pytest.mark.parametrize("page", PAGES)
def test_every_admin_page_is_closed_to_guests_and_users(web, page):
    assert web.test_client().get(page).status_code == 403
    add_user(web, "sara@example.com")
    assert client_for(web, "sara@example.com").get(page).status_code == 403


@pytest.mark.parametrize("page", PAGES)
def test_every_admin_page_opens_for_admins(web, admin, page):
    response = admin.get(page)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"  # admin pages are never cached


def test_admin_actions_are_closed_to_normal_users(web):
    target = add_user(web, "target@example.com")
    add_user(web, "sara@example.com")
    client = client_for(web, "sara@example.com")
    token = csrf_token(client, "/dashboard")
    for url in [f"/admin/users/{target}/deactivate", f"/admin/users/{target}/unlock", "/admin/lists/add"]:
        assert client.post(url, data={"csrf_token": token, "domain": "x.com", "list_type": "block",
                                      "reason": "x"}).status_code == 403
    assert get_user(web, "target@example.com").active


def test_admin_link_shown_only_to_admins(web, admin):
    add_user(web, "sara@example.com")
    assert 'href="/admin/"' in admin.get("/dashboard").get_data(as_text=True)
    assert 'href="/admin/"' not in client_for(web, "sara@example.com").get("/dashboard").get_data(as_text=True)


def test_admin_changes_need_a_csrf_token(web, admin):
    target = add_user(web, "target@example.com")
    assert admin.post(f"/admin/users/{target}/deactivate").status_code == 400
    assert get_user(web, "target@example.com").active


# ------------------------------------------------------------------ dashboard (FR-28)
def test_dashboard_shows_site_numbers_model_results_and_assistant_usage(web, admin):
    add_user(web, "sara@example.com")
    add_report(web, "sara@example.com")
    with web.app_context():
        sara = db.session.scalar(select(User).where(User.email == "sara@example.com"))
        db.session.add(AssistantUsage(user_id=sara.id, day=utcnow().date(), message_count=7, blocked_count=2))
        db.session.commit()
    page = admin.get("/admin/").get_data(as_text=True)
    assert "Reports waiting for review" in page
    assert "90.2%" in page and "87.1%" in page and "0.945" in page          # accuracy, F1, ROC AUC
    assert "78.7% caught" in page and "21.3% missed" in page                 # confusion matrix from recall
    assert "1.4% false alarms" in page and "98.6% correct" in page           # ...and the false positive rate
    assert "69.5%" in page and "Hannousse" in page                           # verdict bands, per-dataset column
    assert "Safe below 20, Suspicious 20–78, Fake 79 and above" in page
    assert "7 / 80" in page and "Prompt-injection attempts blocked today" in page
    assert "test-key" not in page                                            # never the AI key


def test_dashboard_works_without_a_model_card(tmp_path):
    app = make_app(tmp_path)
    with app.app_context():
        db.create_all()
    add_user(app, "admin@example.com", role="admin")
    page = client_for(app, "admin@example.com").get("/admin/").get_data(as_text=True)
    assert "No model card was found" in page


# ------------------------------------------------------------------ users (FR-29)
def test_user_search_matches_name_or_email_literally(web, admin):
    add_user(web, "sara@example.com")
    add_user(web, "ali@example.org")
    page = admin.get("/admin/users?q=example.org").get_data(as_text=True)
    assert "ali@example.org" in page and "sara@example.com" not in page
    assert "sara@example.com" not in admin.get("/admin/users?q=%25").get_data(as_text=True)  # % is not a wildcard


def test_deactivating_a_user_signs_them_out_everywhere(web, admin):
    target = add_user(web, "sara@example.com")
    victim_browser = client_for(web, "sara@example.com")
    assert victim_browser.get("/dashboard").status_code == 200
    response = post(admin, f"/admin/users/{target}/deactivate")
    assert response.status_code == 302
    assert not get_user(web, "sara@example.com").active
    assert victim_browser.get("/dashboard").status_code == 302              # old session no longer works
    assert events(web, "admin_user_deactivated")[0]["email"] == "sara@example.com"

    post(admin, f"/admin/users/{target}/activate")
    assert get_user(web, "sara@example.com").active
    assert events(web, "admin_user_activated")


def test_admin_accounts_cannot_be_deactivated_from_the_website(web, admin):
    me = get_user(web, "admin@example.com").public_id
    other = add_user(web, "second-admin@example.com", role="admin")
    for target in (me, other):
        page = post(admin, f"/admin/users/{target}/deactivate").get_data(as_text=True)
        assert page == "" or "Redirecting" in page
    assert get_user(web, "admin@example.com").active and get_user(web, "second-admin@example.com").active
    assert not events(web, "admin_user_deactivated")


def test_unlocking_a_locked_account(web, admin):
    target = add_user(web, "sara@example.com", failed_logins=3, locked_until=utcnow() + timedelta(minutes=10))
    assert "Locked until" in admin.get("/admin/users?status=locked").get_data(as_text=True)
    post(admin, f"/admin/users/{target}/unlock")
    user = get_user(web, "sara@example.com")
    assert user.locked_until is None and user.failed_logins == 0
    assert events(web, "admin_user_unlocked")


def test_user_page_shows_activity_and_unknown_users_get_404(web, admin):
    target = add_user(web, "sara@example.com")
    add_report(web, "sara@example.com")
    page = admin.get(f"/admin/users/{target}").get_data(as_text=True)
    assert "login.evil-site.xyz" in page and "Deactivate account" in page
    assert admin.get("/admin/users/does-not-exist").status_code == 404


# ------------------------------------------------------------------ reports (FR-30, SR-25)
def test_approving_a_report_can_block_the_exact_site(web, admin):
    add_user(web, "sara@example.com")
    report_id = add_report(web, "sara@example.com")
    post(admin, f"/admin/reports/{report_id}/review", {"approve": "Approve", "list_action": "block"},
         token_page="/admin/scans?tab=reports")
    report = report_row(web, report_id)
    assert report.status == "approved" and report.reviewed_by is not None and report.reviewed_at is not None
    assert list_entry(web, "login.evil-site.xyz") == "block"                # exact host, not the parent domain
    assert list_entry(web, "evil-site.xyz") is None
    assert events(web, "admin_report_approved")[0]["list_change"] == "added"


def test_approving_can_move_a_site_to_the_other_list(web, admin):
    add_user(web, "sara@example.com")
    report_id = add_report(web, "sara@example.com", url="https://shop.example.com/", verdict="fake", suggested="safe")
    with web.app_context():
        db.session.add(DomainList(domain="shop.example.com", list_type="block", reason="old mistake"))
        db.session.commit()
    post(admin, f"/admin/reports/{report_id}/review", {"approve": "Approve", "list_action": "allow"},
         token_page="/admin/scans?tab=reports")
    assert list_entry(web, "shop.example.com") == "allow"


def test_rejecting_a_report_changes_no_list_and_cannot_be_repeated(web, admin):
    add_user(web, "sara@example.com")
    report_id = add_report(web, "sara@example.com")
    post(admin, f"/admin/reports/{report_id}/review", {"reject": "Reject", "list_action": "block"},
         token_page="/admin/scans?tab=reports")
    assert report_row(web, report_id).status == "rejected"
    assert list_entry(web, "login.evil-site.xyz") is None
    post(admin, f"/admin/reports/{report_id}/review", {"approve": "Approve", "list_action": "none"},
         token_page="/admin/scans?tab=reports")
    assert report_row(web, report_id).status == "rejected"                   # a decision is final
    assert len(events(web, "admin_report_rejected")) == 1 and not events(web, "admin_report_approved")


def test_a_script_in_a_report_cannot_run_in_the_admin_browser(web, admin):
    add_user(web, "sara@example.com")
    add_report(web, "sara@example.com", url="http://evil.xyz/<script>alert(1)</script>",
               comment='<img src=x onerror="alert(2)">')
    page = admin.get("/admin/scans?tab=reports").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page
    assert '<img src=x onerror' not in page


def test_only_approved_reports_are_exported_for_retraining(web, admin):
    add_user(web, "sara@example.com")
    approved = add_report(web, "sara@example.com", url="http://=cmd.example.com/x")
    pending = add_report(web, "sara@example.com", url="http://pending.example.com/")
    post(admin, f"/admin/reports/{approved}/review", {"approve": "Approve", "list_action": "none"},
         token_page="/admin/scans?tab=reports")
    rows = list(csv.reader(io.StringIO(admin.get("/admin/reports/export.csv").get_data(as_text=True))))
    assert rows[0] == ["url", "label", "approved_at_utc", "report_id"] and len(rows) == 2
    assert rows[1][0] == "http://=cmd.example.com/x" and rows[1][1] == "fake"
    assert pending not in str(rows)
    assert events(web, "admin_reports_exported")[0]["rows"] == 1


# ------------------------------------------------------------------ allow/block lists (FR-31)
def test_adding_and_removing_a_list_entry(web, admin):
    post(admin, "/admin/lists/add", {"domain": "https://www.Evil-Site.xyz/login?x=1", "list_type": "block",
                                     "reason": "Confirmed phishing"}, token_page="/admin/lists")
    assert list_entry(web, "evil-site.xyz") == "block"                      # lower-case host only
    page = admin.get("/admin/lists").get_data(as_text=True)
    assert "evil-site.xyz" in page and "Confirmed phishing" in page and "admin@example.com" in page

    page = post(admin, "/admin/lists/add", {"domain": "evil-site.xyz", "list_type": "allow", "reason": "again"},
                token_page="/admin/lists").get_data(as_text=True)
    assert list_entry(web, "evil-site.xyz") == "block"                      # duplicates are refused

    with web.app_context():
        entry_id = db.session.scalar(select(DomainList.id).where(DomainList.domain == "evil-site.xyz"))
    post(admin, f"/admin/lists/{entry_id}/remove", token_page="/admin/lists")
    assert list_entry(web, "evil-site.xyz") is None
    assert events(web, "admin_list_added")[0]["reason"] == "Confirmed phishing"
    assert events(web, "admin_list_removed")[0]["site"] == "evil-site.xyz"


@pytest.mark.parametrize("domain, reason", [("javascript:alert(1)", "x"), ("localhost", "x"),
                                            ("example.com", ""), ("a" * 300 + ".com", "x")])
def test_bad_list_entries_are_refused(web, admin, domain, reason):
    post(admin, "/admin/lists/add", {"domain": domain, "list_type": "block", "reason": reason},
         token_page="/admin/lists")
    with web.app_context():
        assert db.session.scalar(select(DomainList.id)) is None


# ------------------------------------------------------------------ audit log (FR-32)
def test_audit_log_filters_by_user_event_and_date(web, admin):
    add_user(web, "sara@example.com")
    with web.app_context():
        sara = db.session.scalar(select(User).where(User.email == "sara@example.com"))
        db.session.add_all([
            AuditLog(user_id=sara.id, action="login_failed", ip_address="203.0.113.5", details='{"reason": "bad password"}'),
            AuditLog(user_id=sara.id, action="login_success", ip_address="203.0.113.5",
                     created_at=utcnow() - timedelta(days=10)),
        ])
        db.session.commit()
    page = admin.get("/admin/audit?user=sara&action=login_failed").get_data(as_text=True)
    assert "203.0.113.5" in page and "reason: bad password" in page and "login_success</code>" not in page
    today = utcnow().date().isoformat()
    page = admin.get(f"/admin/audit?user=sara&from={today}&to={today}").get_data(as_text=True)
    assert "login_failed</code>" in page and "login_success</code>" not in page
    page = admin.get("/admin/audit?from=not-a-date").get_data(as_text=True)
    assert "The wrong date was ignored" in page
