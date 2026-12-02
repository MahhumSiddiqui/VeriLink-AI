"""
Tests for ml/features.py, the code shared by training and the live scanner.

Run from the project folder:   python -m pytest
"""

import socket

import pytest

from ml.features import (FEATURE_NAMES, MAX_URL_LENGTH, InvalidURL, model_features, parse_url,
                         red_flags, top_level_domain)


def codes(url):
    return {flag["code"] for flag in red_flags(parse_url(url))}


# ---------------------------------------------------------------- input validation (FR-02, SR-14)
@pytest.mark.parametrize("bad", ["", "   ", "javascript:alert(1)", "ftp://files.example.com",
                                 "data:text/html,hi", "https://exa mple.com", "http://"])
def test_rejects_invalid_or_dangerous_input(bad):
    with pytest.raises(InvalidURL):
        parse_url(bad)


def test_rejects_overlong_url():
    with pytest.raises(InvalidURL):
        parse_url("https://example.com/" + "a" * MAX_URL_LENGTH)


def test_accepts_plain_domain():
    parsed = parse_url("example.com")
    assert parsed.scheme == ""
    assert parsed.registered_domain == "example.com"


# ---------------------------------------------------------------- normalization (removes dataset shortcuts)
@pytest.mark.parametrize("url", ["https://www.example.com/", "http://example.com", "EXAMPLE.com/",
                                 "https://WWW.Example.COM"])
def test_normalization_removes_scheme_www_and_trailing_slash(url):
    assert parse_url(url).normalized == "example.com"


def test_registered_domain_and_subdomain():
    parsed = parse_url("https://mail.secure.example.co.uk/inbox")
    assert parsed.registered_domain == "example.co.uk"
    assert parsed.subdomain == "mail.secure"
    assert top_level_domain(parsed) == "uk"


# ---------------------------------------------------------------- features
def test_model_features_have_fixed_names_and_numbers():
    feats = model_features(parse_url("https://login-paypal.example.xyz/verify?id=1&x=2"))
    assert list(feats) == FEATURE_NAMES
    assert all(isinstance(v, float) for v in feats.values())
    assert feats["query_params"] == 2
    assert feats["suspicious_words"] >= 2


# ---------------------------------------------------------------- red flags (explainable reasons)
def test_ip_address_is_flagged():
    assert "ip_host" in codes("http://192.168.10.5/login")


def test_at_symbol_is_flagged():
    assert "at_symbol" in codes("https://paypal.com@evil-site.xyz/")


def test_brand_on_wrong_domain_is_flagged():
    assert "brand_mismatch" in codes("http://paypal-secure-login.xyz/verify")


def test_real_brand_domain_is_not_flagged():
    assert "brand_mismatch" not in codes("https://www.paypal.com/signin")


def test_free_hosting_and_shortener_are_flagged():
    assert "free_hosting" in codes("https://account-update.web.app")
    assert "shortener" in codes("bit.ly/3xYz")


def test_punycode_is_flagged():
    assert "punycode" in codes("http://xn--pypal-4ve.com")


def test_normal_link_with_path_has_no_strong_flags():
    strong = {"ip_host", "at_symbol", "brand_mismatch", "punycode", "free_hosting", "shortener"}
    assert not (codes("https://github.com/python/cpython/issues") & strong)


# ---------------------------------------------------------------- security: never touches the network (SR-13)
def test_feature_extraction_makes_no_network_calls(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("feature extraction tried to open a network connection")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    parsed = parse_url("https://secure-login.example-bank.xyz/verify")
    model_features(parsed)
    red_flags(parsed)
