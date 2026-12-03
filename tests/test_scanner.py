"""
Tests for the link scanner (Step 7). A small model is trained here in a few milliseconds, so the
tests (and CI) never need the real 8 MB model file or the training data.

Run from the project folder:   python -m pytest
"""

from __future__ import annotations

import csv
import io
import json
import re
import socket

import joblib
import numpy as np
import pandas as pd
import pytest
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sqlalchemy import func, select

from app.extensions import db
from app.models import DomainList, ModelVersion, Report, Scan, User
from app.scanner import engine
from app.scanner.model_store import LoadedModel, ModelUnavailable, file_sha256, get_model
from app.scanner.routes import csv_safe
from ml.features import FEATURE_NAMES, MODEL_COLUMNS, model_row, parse_url
from tests.conftest import csrf_token, make_app, sign_in

LEGIT = ["https://www.google.com", "https://en.wikipedia.org/wiki/Python", "https://github.com/pallets/flask",
         "https://www.bbc.co.uk/news", "https://docs.python.org/3/library/csv.html", "https://www.microsoft.com/en-us",
         "https://stackoverflow.com/questions", "https://www.amazon.com/books", "https://www.apple.com/iphone",
         "https://www.nytimes.com/section/world"]
PHISH = ["http://paypal-login-verify.secure-account.xyz/update", "http://192.168.1.20/bank/login.php",
         "http://secure-update-account.com/verify?id=123", "http://apple-id-verify.top/login",
         "http://login-microsoftonline.support-help.info/signin", "http://verify-bank-account.online/confirm",
         "http://amazon-prize-claim.win/claim?user=1", "http://dropbox-files-share.xyz/download/login",
         "http://netflix-billing-update.site/account", "http://wallet-unlock-verify.club/login"]
IP_LINK = "http://203.0.113.9/account/login"


@pytest.fixture(scope="module")
def model_dir(tmp_path_factory):
    """Train a tiny model with the same input columns as the real one and write a matching model card."""
    folder = tmp_path_factory.mktemp("model")
    rows = [model_row(parse_url(url)) for url in LEGIT + PHISH]
    frame = pd.DataFrame(rows, columns=MODEL_COLUMNS)
    labels = [0] * len(LEGIT) + [1] * len(PHISH)
    pipeline = make_pipeline(
        ColumnTransformer([
            ("text", HashingVectorizer(analyzer="char", ngram_range=(3, 5), n_features=2**12, alternate_sign=False), "normalized"),
            ("numbers", StandardScaler(), FEATURE_NAMES),
            ("tld", OneHotEncoder(handle_unknown="ignore"), ["tld"]),
        ]),
        LogisticRegression(max_iter=500),
    ).fit(frame, labels)
    joblib.dump(pipeline, folder / "verilink_model.joblib")
    card = {"version": "test-1", "algorithm": "Logistic Regression", "file": "verilink_model.joblib",
            "sha256": file_sha256(folder / "verilink_model.joblib"),
            "thresholds": {"suspicious_from": 0.2, "fake_from": 0.79}, "trained_at": "2026-12-02 09:00 UTC",
            "feature_importance": {"is_ip_host": 0.05, "brand_mismatch": 0.02, "suspicious_words": 0.01},
            "test_metrics": {"accuracy": 0.9}}
    (folder / "model_card.json").write_text(json.dumps(card), encoding="utf-8")
    return folder


@pytest.fixture()
def web(tmp_path, model_dir):
    app = make_app(tmp_path, MODEL_DIR=str(model_dir))
    with app.app_context():
        db.create_all()
    return app


def add_user(app, email="sara@example.com") -> str:
    with app.app_context():
        user = User(name="Sara Ahmed", email=email, password_hash="x", is_verified=True)
        db.session.add(user)
        db.session.commit()
        return user.get_id()


def user_id(app, email="sara@example.com") -> int:
    with app.app_context():
        return db.session.scalar(select(User.id).where(User.email == email))


def scan(client, url):
    return client.post("/scan", data={"csrf_token": csrf_token(client, "/"), "url": url})


def count_scans(app) -> int:
    with app.app_context():
        return db.session.scalar(select(func.count(Scan.id)))


def add_scan(app, owner_email, url, verdict="safe", score=5) -> str:
    with app.app_context():
        item = Scan(user_id=user_id(app, owner_email), url=url, domain=parse_url(url).registered_domain,
                    verdict=verdict, risk_score=score, reasons="[]")
        db.session.add(item)
        db.session.commit()
        return item.public_id


# ------------------------------------------------------------------ checking links (FR-01 to FR-08)
def test_guest_can_check_a_link_and_nothing_is_stored(web):
    client = web.test_client()
    page = scan(client, IP_LINK).get_data(as_text=True)
    assert "This link looks fake" in page and "IP address instead of a website name" in page
    assert "Do not enter passwords" in page                      # FR-08 warning
    assert count_scans(web) == 0                                 # guests: minimum data, nothing saved


@pytest.mark.parametrize("bad", ["javascript:alert(1)", "ftp://files.example.com", "data:text/html,hi",
                                 "https://" + "a" * 2100 + ".com", "not a link at all", ""])
def test_invalid_links_are_refused(web, bad):
    response = scan(web.test_client(), bad)
    assert response.status_code == 400
    assert count_scans(web) == 0


def test_signed_in_scan_is_saved_and_shown(web):
    client = web.test_client()
    sign_in(web, client, add_user(web))
    response = scan(client, IP_LINK)
    assert response.status_code == 302 and response.headers["Location"].startswith("/scan/")
    page = client.get(response.headers["Location"]).get_data(as_text=True)
    assert "This link looks fake" in page and "203.0.113.9" in page
    with web.app_context():
        saved = db.session.scalar(select(Scan))
        assert saved.verdict == "fake" and saved.risk_score >= 80 and saved.decided_by == "model"
        assert len(saved.public_id) >= 20                          # random id, not 1, 2, 3...


def test_verdict_bands_follow_the_model_card():
    model = LoadedModel(None, "x", "x", "x", suspicious_from=20, fake_from=79, importance={}, version_id=None)
    assert [engine.verdict_for(s, model) for s in (0, 19, 20, 78, 79, 100)] == \
        ["safe", "safe", "suspicious", "suspicious", "fake", "fake"]


def test_red_flag_floor_beats_a_low_model_score(web, monkeypatch):
    with web.test_request_context():
        model = get_model()
        monkeypatch.setattr(model.estimator, "predict_proba", lambda frame: np.array([[0.99, 0.01]]))
        result = engine.analyse(IP_LINK)
    assert result.risk_score >= 80 and result.verdict == "fake"   # IP floor 80, plus +5 for no HTTPS
    assert result.reasons[0].startswith("Uses an IP address")       # most important sign first


def test_scanner_never_opens_the_link(web, monkeypatch):
    def no_network(*args, **kwargs):
        raise AssertionError("the scanner tried to open a network connection")
    monkeypatch.setattr(socket.socket, "connect", no_network)
    page = scan(web.test_client(), "https://paypal-secure-login.example.xyz/verify").get_data(as_text=True)
    assert "Risk score" in page                                     # SSRF is impossible: nothing is fetched


def test_scanned_link_is_shown_as_text_never_as_a_link(web):
    url = "https://evil.example/<script>alert(1)</script>"
    page = scan(web.test_client(), url).get_data(as_text=True)
    assert "<script>alert(1)</script>" not in page                  # escaped (no XSS)
    assert not re.search(r'href="[^"]*evil\.example', page)          # users can't click a risky link by accident


# ------------------------------------------------------------------ allowlist and blocklist (FR-03)
def test_lists_decide_before_the_model_and_the_most_specific_entry_wins(web):
    with web.app_context():
        db.session.add_all([DomainList(domain="example.com", list_type="allow", reason="test"),
                            DomainList(domain="bad.example.com", list_type="block", reason="test")])
        db.session.commit()
    client = web.test_client()
    assert "This link looks safe" in scan(client, "http://login.example.com/x").get_data(as_text=True)
    page = scan(client, "https://shop.bad.example.com").get_data(as_text=True)
    assert "This link looks fake" in page and "blocklist" in page


def test_lists_still_work_when_the_model_is_missing(tmp_path):
    app = make_app(tmp_path, MODEL_DIR=str(tmp_path / "no-model-here"))
    with app.app_context():
        db.create_all()
        db.session.add(DomainList(domain="example.org", list_type="allow", reason="test"))
        db.session.commit()
    client = app.test_client()
    assert "This link looks safe" in scan(client, "example.org").get_data(as_text=True)
    assert scan(client, "unknown-site.net").status_code == 503


# ------------------------------------------------------------------ model safety (SR-24)
def test_tampered_model_file_is_refused(tmp_path, model_dir, caplog):
    folder = tmp_path / "tampered"
    folder.mkdir()
    (folder / "model_card.json").write_bytes((model_dir / "model_card.json").read_bytes())
    data = bytearray((model_dir / "verilink_model.joblib").read_bytes())
    data[-10] ^= 0xFF                                               # change a single byte
    (folder / "verilink_model.joblib").write_bytes(bytes(data))
    app = make_app(tmp_path, MODEL_DIR=str(folder))
    with app.app_context():
        db.create_all()
    response = scan(app.test_client(), "https://example.com")
    assert response.status_code == 503 and "not available" in response.get_data(as_text=True)
    assert "fingerprint does not match" in caplog.text


def test_model_card_cannot_point_outside_the_model_folder(tmp_path, model_dir):
    folder = tmp_path / "trick"
    folder.mkdir()
    card = json.loads((model_dir / "model_card.json").read_text())
    card["file"] = "../../somewhere/else.joblib"
    (folder / "model_card.json").write_text(json.dumps(card))
    app = make_app(tmp_path, MODEL_DIR=str(folder))
    with app.app_context():
        db.create_all()
        with app.test_request_context(), pytest.raises(ModelUnavailable, match="unexpected file"):
            get_model()


def test_model_version_is_recorded_and_linked_to_scans(web):
    client = web.test_client()
    sign_in(web, client, add_user(web))
    scan(client, "https://example.com/page")
    with web.app_context():
        version = db.session.scalar(select(ModelVersion).where(ModelVersion.is_active))
        assert version.version == "test-1" and len(version.sha256) == 64
        assert db.session.scalar(select(Scan.model_version_id)) == version.id


# ------------------------------------------------------------------ limits (FR-09)
def test_guests_get_5_scans_per_hour_and_users_60(tmp_path, model_dir):
    app = make_app(tmp_path, MODEL_DIR=str(model_dir), RATELIMIT_ENABLED=True)
    with app.app_context():
        db.create_all()
    guest = app.test_client()
    codes = [scan(guest, "https://example.com").status_code for _ in range(6)]
    assert codes[:5] == [200] * 5 and codes[5] == 429
    assert "Scan limit reached" in scan(guest, "https://example.com").get_data(as_text=True)

    member = app.test_client()
    sign_in(app, member, add_user(app))
    assert all(scan(member, "https://example.com").status_code == 302 for _ in range(6))


# ------------------------------------------------------------------ ownership (SR-10, IDOR)
def test_other_users_cannot_see_delete_or_report_a_scan(web):
    add_user(web, "owner@example.com")
    scan_id = add_scan(web, "owner@example.com", "https://example.com/private")
    intruder = web.test_client()
    sign_in(web, intruder, add_user(web, "intruder@example.com"))
    token = csrf_token(intruder, "/dashboard")
    assert intruder.get(f"/scan/{scan_id}").status_code == 404
    assert intruder.post(f"/scan/{scan_id}/delete", data={"csrf_token": token}).status_code == 404
    assert intruder.post(f"/scan/{scan_id}/report", data={"csrf_token": token, "suggested_label": "fake"}).status_code == 404
    assert "example.com/private" not in intruder.get("/history").get_data(as_text=True)
    assert web.test_client().get(f"/scan/{scan_id}").status_code == 302   # guests are sent to sign in
    assert count_scans(web) == 1


def test_delete_needs_csrf_and_removes_the_scan(web):
    client = web.test_client()
    sign_in(web, client, add_user(web))
    scan_id = add_scan(web, "sara@example.com", "https://example.com")
    assert client.post(f"/scan/{scan_id}/delete").status_code == 400
    client.post(f"/scan/{scan_id}/delete", data={"csrf_token": csrf_token(client, "/dashboard")})
    assert count_scans(web) == 0


# ------------------------------------------------------------------ history, search, CSV (FR-19)
def test_history_search_and_filter(web):
    client = web.test_client()
    sign_in(web, client, add_user(web))
    add_scan(web, "sara@example.com", "https://paypal-check.example.net/login", "fake", 95)
    add_scan(web, "sara@example.com", "https://www.example.org/news", "safe", 3)
    page = client.get("/history?q=paypal").get_data(as_text=True)
    assert "paypal-check" in page and "example.org/news" not in page
    page = client.get("/history?verdict=safe").get_data(as_text=True)
    assert "example.org/news" in page and "paypal-check" not in page
    page = client.get("/history?q=%25").get_data(as_text=True)      # "%" is searched literally, not "match all"
    assert "No scans match" in page


def test_csv_export_has_only_own_scans_and_cannot_run_formulas(web):
    add_user(web, "other@example.com")
    add_scan(web, "other@example.com", "https://someone-else.example.com")
    client = web.test_client()
    sign_in(web, client, add_user(web))
    add_scan(web, "sara@example.com", "https://mine.example.com/page", "suspicious", 40)
    response = client.get("/history/export.csv")
    assert response.mimetype == "text/csv" and "attachment" in response.headers["Content-Disposition"]
    rows = list(csv.reader(io.StringIO(response.get_data(as_text=True))))
    assert rows[0][1] == "Link" and len(rows) == 2 and rows[1][1] == "https://mine.example.com/page"
    for dangerous in ("=HYPERLINK(\"http://x\")", "+1+1", "-2", "@SUM(A1)"):
        assert csv_safe(dangerous) == "'" + dangerous


def test_dashboard_counts_and_latest(web):
    client = web.test_client()
    sign_in(web, client, add_user(web))
    add_scan(web, "sara@example.com", "https://a.example.com", "safe")
    add_scan(web, "sara@example.com", "https://b.example.com", "fake", 99)
    page = client.get("/dashboard").get_data(as_text=True)
    assert "Links checked" in page and "b.example.com" in page and 'aria-label="Safe 1, Suspicious 0, Fake 1"' in page


# ------------------------------------------------------------------ report a wrong result
def test_report_a_wrong_result(web):
    client = web.test_client()
    sign_in(web, client, add_user(web))
    scan_id = add_scan(web, "sara@example.com", "https://example.com/shop", "fake", 90)
    token = csrf_token(client, f"/scan/{scan_id}")
    page = client.post(f"/scan/{scan_id}/report", data={"csrf_token": token, "suggested_label": "fake"},
                       follow_redirects=True).get_data(as_text=True)
    assert "Choose a different result" in page
    client.post(f"/scan/{scan_id}/report", data={"csrf_token": token, "suggested_label": "safe",
                                                 "comment": "My own shop"})
    page = client.post(f"/scan/{scan_id}/report", data={"csrf_token": token, "suggested_label": "safe"},
                       follow_redirects=True).get_data(as_text=True)
    assert "already reported" in page
    with web.app_context():
        reports = db.session.scalars(select(Report)).all()
        assert len(reports) == 1 and reports[0].status == "pending" and reports[0].comment == "My own shop"
    assert "Pending" in client.get("/history?tab=reports").get_data(as_text=True)
