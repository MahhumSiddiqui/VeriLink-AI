"""
Tests for the interface (Step 10): Privacy & Terms (FR-34), accessibility (NFR-04) and page structure.

Run from the project folder:   python -m pytest
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from app.extensions import db
from app.models import Scan
from tests.conftest import sign_in

CSS = (Path(__file__).resolve().parents[1] / "app" / "static" / "css" / "style.css").read_text(encoding="utf-8")


def theme_colours(selector: str) -> dict:
    block = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", CSS).group(1)
    return dict(re.findall(r"--([a-z-]+):\s*(#[0-9A-Fa-f]{6})", block))


def contrast(foreground: str, background: str) -> float:
    """WCAG 2 contrast ratio between two #RRGGBB colours."""
    def luminance(colour):
        channels = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        channels = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
        return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]
    light, dark = sorted([luminance(foreground), luminance(background)], reverse=True)
    return (light + 0.05) / (dark + 0.05)


# ------------------------------------------------------------------ Privacy & Terms (FR-34)
def test_privacy_and_terms_page_is_public_and_names_every_outside_service(client):
    response = client.get("/privacy")
    page = response.get_data(as_text=True)
    assert response.status_code == 200
    assert 'id="privacy"' in page and 'id="terms"' in page
    for service in ("Cloudflare Workers AI", "Brevo", "Have I Been Pwned", "Microsoft Azure"):
        assert service in page
    assert "90 days" in page and "Argon2id" in page
    assert "Content-Security-Policy" in response.headers


def test_terms_address_opens_the_terms_section(client):
    response = client.get("/terms")
    assert response.status_code == 302 and response.headers["Location"].endswith("/privacy#terms")


@pytest.mark.parametrize("path", ["/", "/auth/sign-in", "/privacy", "/page-that-does-not-exist"])
def test_every_page_links_to_privacy_and_terms(client, path):
    assert 'href="/privacy"' in client.get(path).get_data(as_text=True)


def test_sign_up_mentions_the_terms(client):
    page = client.get("/auth/sign-up").get_data(as_text=True)
    assert 'href="/privacy#terms"' in page and "Terms of Use" in page


def test_outside_links_do_not_leak_the_page_address(client):
    page = client.get("/").get_data(as_text=True)
    links = re.findall(r'<a [^>]*href="https://[^"]*"[^>]*>', page)
    assert links and all('rel="noopener noreferrer"' in link for link in links)


# ------------------------------------------------------------------ accessibility (NFR-04)
@pytest.mark.parametrize("selector", ['[data-theme="dark"]', '[data-theme="light"]', '[data-theme="eyecare"]'])
def test_theme_colours_meet_wcag_aa_contrast(selector):
    colours = theme_colours(selector)
    for text in ("text", "muted", "link", "safe", "suspicious", "fake", "icon"):
        for background in ("bg", "card"):
            assert contrast(colours[text], colours[background]) >= 4.5, (selector, text, background)
    assert contrast(colours["accent-text"], colours["accent"]) >= 4.5    # buttons, chat bubbles
    assert contrast(colours["accent-text"], colours["fake"]) >= 4.5      # red "danger" buttons


def test_auto_theme_on_a_light_device_uses_exactly_the_light_colours():
    auto = re.search(r"prefers-color-scheme: light\)\s*\{\s*:root:not\(\[data-theme\]\)\s*\{([^}]*)\}", CSS).group(1)
    assert dict(re.findall(r"--([a-z-]+):\s*(#[0-9A-Fa-f]{6})", auto)) == theme_colours('[data-theme="light"]')


@pytest.mark.parametrize("path", ["/", "/auth/sign-in", "/auth/sign-up", "/privacy", "/page-that-does-not-exist"])
def test_pages_have_a_language_one_main_heading_and_a_skip_link(client, path):
    page = client.get(path).get_data(as_text=True)
    assert '<html lang="en"' in page
    assert len(re.findall(r"<h1[ >]", page)) == 1
    assert 'class="skip-link" href="#content"' in page and '<main id="content"' in page


def test_current_page_is_marked_in_the_navigation(app, client, make_user):
    sign_in(app, client, make_user())
    page = client.get("/history").get_data(as_text=True)
    assert re.search(r'href="/history" aria-current="page"', page)
    assert not re.search(r'href="/dashboard" aria-current="page"', page)


def test_charts_have_a_text_alternative(app, client, make_user):
    user = make_user()
    db.session.add(Scan(user_id=user.id, url="https://example.com/", domain="example.com", verdict="safe",
                        risk_score=3, reasons="[]"))
    db.session.commit()
    sign_in(app, client, user)
    page = client.get("/dashboard").get_data(as_text=True)
    assert re.search(r'<svg class="bars"[^>]*role="img"[^>]*aria-label="Safe 1, Suspicious 0, Fake 0"', page)


def test_result_page_explains_a_score_without_warning_signs(app, client, make_user):
    user = make_user()
    scan = Scan(user_id=user.id, url="https://example.com/", domain="example.com", verdict="suspicious",
                risk_score=30, reasons="[]")
    db.session.add(scan)
    db.session.commit()
    sign_in(app, client, user)
    page = client.get(f"/scan/{scan.public_id}").get_data(as_text=True)
    assert "No specific warning signs were found" in page
