"""
VeriLink AI: how a link is checked (FR-01 to FR-08).

  1. Validate the text (http/https or a plain domain, at most 2,048 characters).
  2. Allowlist / blocklist set by admins: a match decides at once (0 = Safe, 100 = Fake).
  3. The ML model reads ~24 numbers + the letter patterns of the link and gives a calibrated
     phishing probability. Risk score = probability x 100, rounded.
  4. Transparent red flags adjust the score: a strong warning sign sets a minimum score
     ("floor", e.g. an IP address instead of a name = at least 80); smaller signs add points ("bump").
  5. Verdict bands from the model card: below 20 Safe, 20-78 Suspicious, 79+ Fake.

The server NEVER opens or downloads the link. It only reads the text, so a malicious site
can never attack the server, and the server can't be tricked into calling internal
addresses (SSRF, SR-13).
"""

from __future__ import annotations

from dataclasses import dataclass, field

import pandas as pd
from sqlalchemy import select

from app.extensions import db
from app.models import DomainList
from app.scanner.model_store import LoadedModel, get_model
from ml.features import MODEL_COLUMNS, InvalidURL, ParsedURL, model_row, parse_url, red_flags

__all__ = ["InvalidURL", "ScanResult", "analyse", "ADVICE"]

# Which model feature each red flag belongs to, so reasons can be ranked by the model's own
# permutation importance (from the model card).
FLAG_FEATURE = {
    "ip_host": "is_ip_host", "at_symbol": "has_at_symbol", "brand_mismatch": "brand_mismatch",
    "punycode": "is_punycode", "free_hosting": "is_free_hosting", "shortener": "is_shortener",
    "unusual_port": "has_port", "suspicious_words": "suspicious_words",
    "many_subdomains": "subdomain_levels", "long_url": "url_length", "no_https": None,
}

ADVICE = {
    "safe": [
        "No warning signs were found, but no checker is perfect.",
        "Before typing a password, check that the address bar shows the exact site you expect.",
    ],
    "suspicious": [
        "Do not enter passwords, card numbers or personal details on this site.",
        "If the message claims to be from a company, go to its official website by typing the address yourself.",
        "When in doubt, ask the sender through another channel (a phone call, not a reply).",
    ],
    "fake": [
        "Do not open this link, and do not enter any information on it.",
        "Delete the message it came in, or report it as phishing.",
        "If you already entered a password, change it now and turn on 2FA. If you entered card details, call your bank.",
    ],
}


@dataclass
class ScanResult:
    url: str
    domain: str
    risk_score: int
    verdict: str
    decided_by: str                       # "model", "allowlist" or "blocklist"
    reasons: list[str] = field(default_factory=list)
    model: LoadedModel | None = None


def _candidate_domains(parsed: ParsedURL) -> list[str]:
    """login.secure.paypal.com -> [login.secure.paypal.com, secure.paypal.com, paypal.com]"""
    if parsed.is_ip or not parsed.registered_domain:
        return [parsed.host]
    parts = parsed.host.split(".")
    stop = len(parsed.registered_domain.split("."))
    return [".".join(parts[i:]) for i in range(0, len(parts) - stop + 1)]


def list_match(parsed: ParsedURL) -> DomainList | None:
    """The most specific entry wins (a blocked subdomain beats an allowed parent domain)."""
    candidates = _candidate_domains(parsed)
    entries = db.session.scalars(select(DomainList).where(DomainList.domain.in_(candidates))).all()
    return max(entries, key=lambda entry: len(entry.domain), default=None)


def verdict_for(score: int, model: LoadedModel) -> str:
    if score >= model.fake_from:
        return "fake"
    return "suspicious" if score >= model.suspicious_from else "safe"


def _ranked_messages(flags: list[dict], model: LoadedModel) -> list[str]:
    def importance(flag: dict) -> tuple[float, int]:
        feature = FLAG_FEATURE.get(flag["code"])
        return (model.importance.get(feature, 0.0) if feature else 0.0, flag["floor"] + flag["bump"])
    return [flag["message"] for flag in sorted(flags, key=importance, reverse=True)]


def analyse(raw: str) -> ScanResult:
    """Check one link. Raises InvalidURL for bad input, ModelUnavailable if the model is unsafe."""
    parsed = parse_url(raw)
    domain = parsed.registered_domain or parsed.host

    entry = list_match(parsed)
    if entry is not None:
        blocked = entry.list_type == "block"
        reason = ("This site is on VeriLink AI's blocklist of known fake sites." if blocked
                  else "This site is on VeriLink AI's list of known safe sites.")
        return ScanResult(url=parsed.original, domain=domain, risk_score=100 if blocked else 0,
                          verdict="fake" if blocked else "safe",
                          decided_by="blocklist" if blocked else "allowlist", reasons=[reason])

    model = get_model()
    frame = pd.DataFrame([model_row(parsed)], columns=MODEL_COLUMNS)
    probability = float(model.estimator.predict_proba(frame)[0, 1])
    model_score = round(probability * 100)

    flags = red_flags(parsed)
    floor = max((flag["floor"] for flag in flags), default=0)
    bumps = sum(flag["bump"] for flag in flags)
    score = max(0, min(100, max(model_score, floor) + bumps))
    verdict = verdict_for(score, model)

    reasons = _ranked_messages(flags, model)
    if not reasons:
        reasons = (["No common warning signs were found in the link."] if verdict == "safe" else
                   ["The overall pattern of this link looks like known phishing links."])
    reasons.append(f"The AI model rated the link's pattern {model_score} out of 100.")
    return ScanResult(url=parsed.original, domain=domain, risk_score=score, verdict=verdict,
                      decided_by="model", reasons=reasons, model=model)
