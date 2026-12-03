"""
VeriLink AI: URL feature extraction.

This file is shared by training (ml/train.py) and the live website (the scanner in
Step 7), so a URL is turned into numbers in exactly the same way in both places
(train-serve consistency).

Security: it only reads the TEXT of the URL. It never opens the link and never makes
a network request, so a malicious link cannot attack the server (SSRF prevention).
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import urlsplit

import tldextract

# Offline public suffix list bundled with tldextract: no downloads at runtime and no
# cache files written to disk (cache_dir=None).
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

MAX_URL_LENGTH = 2048  # FR-02 / SR-14: longer input is rejected before any processing

# Words that phishing links often use to create urgency or imitate a login page.
SUSPICIOUS_WORDS = (
    "login", "signin", "logon", "verify", "verification", "secure", "security", "account",
    "update", "confirm", "password", "banking", "wallet", "recover", "unlock", "suspend",
    "billing", "invoice", "payment", "webscr", "authenticate", "auth", "support", "claim",
    "reward", "bonus", "gift", "free", "airdrop", "alert",
)

# Frequently impersonated brands and the domains they really own.
BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.me"),
    "apple": ("apple.com",),
    "icloud": ("icloud.com", "apple.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com"),
    "office365": ("office.com", "microsoft.com"),
    "outlook": ("outlook.com", "live.com", "office.com", "microsoft.com"),
    "netflix": ("netflix.com",),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.de", "amazon.in", "amazon.ae", "amazon.sa"),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com", "whatsapp.net"),
    "google": ("google.com", "google.com.pk", "google.co.uk", "googleusercontent.com"),
    "gmail": ("gmail.com", "google.com"),
    "metamask": ("metamask.io",),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
    "dhl": ("dhl.com", "dhl.de"),
    "fedex": ("fedex.com",),
    "usps": ("usps.com",),
    "chase": ("chase.com",),
    "wellsfargo": ("wellsfargo.com",),
    "bankofamerica": ("bankofamerica.com",),
    "adobe": ("adobe.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "dropbox": ("dropbox.com",),
    "linkedin": ("linkedin.com",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "roblox": ("roblox.com",),
    "yahoo": ("yahoo.com",),
    "telegram": ("telegram.org", "t.me"),
    "opensea": ("opensea.io",),
    "trezor": ("trezor.io",),
    "ledger": ("ledger.com",),
}

# Free website builders and file hosts that phishing kits often use (FR-07 reasons).
FREE_HOSTING = {
    "web.app", "firebaseapp.com", "repl.co", "replit.app", "weeblysite.com", "weebly.com",
    "ipfs.io", "dweb.link", "cf-ipfs.com", "infura-ipfs.io", "fleek.co", "workers.dev",
    "pages.dev", "square.site", "godaddysites.com", "pantheonsite.io", "glitch.me",
    "wixsite.com", "webwave.dev", "netlify.app", "vercel.app", "github.io", "gitbook.io",
    "000webhostapp.com", "blogspot.com", "herokuapp.com", "azurewebsites.net", "r2.dev",
    "duckdns.org", "ngrok.io", "ngrok-free.app", "sites.google.com", "framer.app",
    "webflow.io", "carrd.co", "jimdosite.com", "mystrikingly.com", "wordpress.com",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "tiny.cc", "shorturl.at", "rb.gy", "s.id", "lnkd.in", "bl.ink", "t.ly",
}

FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "query_length", "subdomain_levels",
    "path_segments", "query_params", "host_dots", "host_hyphens", "path_hyphens",
    "digit_count", "digit_ratio", "special_chars", "host_entropy", "path_entropy",
    "suspicious_words", "brand_mismatch", "is_ip_host", "has_at_symbol", "is_punycode",
    "is_free_hosting", "is_shortener", "has_port", "double_slash_in_path",
]


class InvalidURL(ValueError):
    """Raised when the input is not a usable http/https URL (FR-02)."""


@dataclass(frozen=True)
class ParsedURL:
    original: str
    scheme: str            # "http", "https", or "" when the user typed only a domain
    host: str              # lower-case host without "www."
    registered_domain: str # e.g. "paypal.com" for "secure.paypal.com"
    subdomain: str         # e.g. "secure"
    suffix: str            # e.g. "com", "co.uk"
    path: str
    query: str
    port: int | None
    is_ip: bool
    normalized: str        # what the model reads: host + path + query, no scheme/www/trailing "/"


def parse_url(raw: str) -> ParsedURL:
    """Validate and split a URL into its parts. Raises InvalidURL for bad input."""
    if not isinstance(raw, str):
        raise InvalidURL("The link must be text.")
    text = raw.strip()
    if not text:
        raise InvalidURL("Please enter a link.")
    if len(text) > MAX_URL_LENGTH:
        raise InvalidURL(f"Links longer than {MAX_URL_LENGTH} characters are not accepted.")
    if any(ch.isspace() for ch in text) or any(ord(ch) < 32 for ch in text):
        raise InvalidURL("Links cannot contain spaces or control characters.")

    lowered = text.lower()
    scheme = ""
    match = re.match(r"^([a-z][a-z0-9+.-]*)://", lowered)
    if match:
        scheme = match.group(1)
        if scheme not in ("http", "https"):
            raise InvalidURL("Only http and https links can be checked.")
        to_parse = text
    elif re.match(r"^(javascript|data|vbscript|file|mailto|ftp|about|blob|chrome|ms-[a-z-]+):", lowered):
        raise InvalidURL("Only http and https links can be checked.")
    else:
        to_parse = "http://" + text  # a plain domain such as "example.com"

    try:
        parts = urlsplit(to_parse)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError as exc:  # e.g. a broken IPv6 address or an invalid port
        raise InvalidURL("This does not look like a valid link.") from exc
    if not host:
        raise InvalidURL("This does not look like a valid link.")

    is_ip = _is_ip(host)
    if host.startswith("www."):
        host = host[4:]

    if is_ip:
        registered, subdomain, suffix = host, "", ""
    else:
        ext = _EXTRACT(host)
        suffix = ext.suffix.lower()
        registered = f"{ext.domain}.{suffix}".lower() if suffix else ext.domain.lower()
        subdomain = ext.subdomain.lower()
        if not ext.domain:
            raise InvalidURL("This does not look like a valid link.")

    path = parts.path or ""
    query = parts.query or ""
    normalized = (host + path.lower() + (("?" + query.lower()) if query else "")).rstrip("/")

    return ParsedURL(
        original=text, scheme=scheme, host=host, registered_domain=registered,
        subdomain=subdomain, suffix=suffix, path=path, query=query, port=port,
        is_ip=is_ip, normalized=normalized,
    )


def model_features(parsed: ParsedURL) -> dict[str, float]:
    """The 24 numeric features the model uses, in FEATURE_NAMES order."""
    norm = parsed.normalized
    host = parsed.host
    path = parsed.path.lower()
    digits = sum(ch.isdigit() for ch in norm)
    sub_levels = len([p for p in parsed.subdomain.split(".") if p]) if parsed.subdomain else 0
    values = {
        "url_length": len(norm),
        "host_length": len(host),
        "path_length": len(path.rstrip("/")),
        "query_length": len(parsed.query),
        "subdomain_levels": sub_levels,
        "path_segments": len([s for s in path.split("/") if s]),
        "query_params": len([q for q in parsed.query.split("&") if q]) if parsed.query else 0,
        "host_dots": host.count("."),
        "host_hyphens": host.count("-"),
        "path_hyphens": path.count("-"),
        "digit_count": digits,
        "digit_ratio": digits / len(norm) if norm else 0.0,
        "special_chars": sum(norm.count(c) for c in "@~%=&;+!$*"),
        "host_entropy": _entropy(host),
        "path_entropy": _entropy(path),
        "suspicious_words": _count_words(norm),
        "brand_mismatch": 1 if brand_mismatch(parsed) else 0,
        "is_ip_host": 1 if parsed.is_ip else 0,
        "has_at_symbol": 1 if "@" in parsed.original.split("://", 1)[-1] else 0,
        "is_punycode": 1 if "xn--" in host else 0,
        "is_free_hosting": 1 if _on_free_hosting(parsed) else 0,
        "is_shortener": 1 if parsed.registered_domain in URL_SHORTENERS else 0,
        "has_port": 1 if parsed.port not in (None, 80, 443) else 0,
        "double_slash_in_path": 1 if "//" in path else 0,
    }
    return {name: float(values[name]) for name in FEATURE_NAMES}


def top_level_domain(parsed: ParsedURL) -> str:
    """Last part of the suffix, e.g. 'uk' for 'co.uk'. 'ip' for IP addresses."""
    if parsed.is_ip:
        return "ip"
    return parsed.suffix.split(".")[-1] if parsed.suffix else "none"


def brand_mismatch(parsed: ParsedURL) -> str | None:
    """Return the impersonated brand if a brand name appears outside its real domain."""
    tokens = [t for t in re.split(r"[^a-z0-9]+", parsed.normalized) if t]
    for brand, official in BRANDS.items():
        found = any((t == brand) or (len(brand) >= 5 and brand in t) for t in tokens)
        if found and parsed.registered_domain not in official:
            return brand
    return None


MODEL_COLUMNS = FEATURE_NAMES + ["tld", "normalized"]  # the exact columns the model was trained on


def model_row(parsed: ParsedURL) -> dict:
    """One input row in exactly the shape used for training (shared by ml/train.py and the live scanner)."""
    row = model_features(parsed)
    row["tld"] = top_level_domain(parsed)
    row["normalized"] = parsed.normalized
    return row


def red_flags(parsed: ParsedURL) -> list[dict]:
    """
    Transparent warning signs used by the scanner (Step 7) alongside the ML score.
    'floor' = the lowest risk score this sign allows; 'bump' = points added.
    """
    flags: list[dict] = []
    if parsed.is_ip:
        flags.append(_flag("ip_host", "Uses an IP address instead of a website name.", floor=80))
    if "@" in parsed.original.split("://", 1)[-1]:
        flags.append(_flag("at_symbol", "Contains '@', which can hide the real destination.", floor=70))
    brand = brand_mismatch(parsed)
    if brand:
        flags.append(_flag("brand_mismatch",
                           f"Mentions '{brand}', but the real domain is {parsed.registered_domain}.", floor=75))
    if "xn--" in parsed.host:
        flags.append(_flag("punycode", "Uses look-alike international characters in the address.", floor=60))
    if _on_free_hosting(parsed):
        flags.append(_flag("free_hosting",
                           f"Hosted on a free website service often abused for phishing ({parsed.registered_domain}).",
                           floor=45))
    if parsed.registered_domain in URL_SHORTENERS:
        flags.append(_flag("shortener", "A shortened link hides the real destination.", floor=45))
    if parsed.port not in (None, 80, 443):
        flags.append(_flag("unusual_port", "Uses an unusual network port.", bump=10))
    words = _count_words(parsed.normalized)
    if words >= 2:
        flags.append(_flag("suspicious_words", "Contains several words often used in phishing (e.g. login, verify).", bump=10))
    levels = len([p for p in parsed.subdomain.split(".") if p]) if parsed.subdomain else 0
    if levels >= 4:
        flags.append(_flag("many_subdomains", "Has an unusually long chain of subdomains.", bump=10))
    if parsed.scheme == "http":
        flags.append(_flag("no_https", "Does not use a secure (HTTPS) connection.", bump=5))
    if len(parsed.normalized) > 100:
        flags.append(_flag("long_url", "The link is unusually long.", bump=5))
    return flags


# ---------------------------------------------------------------- helpers
def _flag(code: str, message: str, floor: int = 0, bump: int = 0) -> dict:
    return {"code": code, "message": message, "floor": floor, "bump": bump}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _count_words(text: str) -> int:
    return sum(1 for w in SUSPICIOUS_WORDS if w in text)


def _on_free_hosting(parsed: ParsedURL) -> bool:
    if parsed.registered_domain in FREE_HOSTING:
        return True
    # entries such as "sites.google.com" include a subdomain
    return any(parsed.host == h or parsed.host.endswith("." + h) for h in FREE_HOSTING if h.count(".") >= 2)
