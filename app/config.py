"""
VeriLink AI: configuration.

Secrets are read from a file OUTSIDE the project folder (SR-19, design decision D-08):
- Laptop: the sibling folder  <Projects>\\VeriLink-secrets\\.env  (created by scripts/generate_secrets.py)
- Server: the path in the VERILINK_ENV_FILE environment variable (/etc/verilink/verilink.env)

The values go into the app's settings only. They are NOT copied into os.environ, so other
programs started by the app never inherit them.

If a required secret is missing or too short, the app refuses to start (fail securely).
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import secrets
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import dotenv_values

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SECRETS_FILE = PROJECT_ROOT.parent / "VeriLink-secrets" / ".env"
REQUIRED_SECRETS = ("SECRET_KEY", "PASSWORD_PEPPER", "FERNET_KEY")
MIN_SECRET_LENGTH = 32
ENVIRONMENTS = ("development", "production", "testing")


class ConfigError(RuntimeError):
    """Raised when the configuration is missing or unsafe. The app will not start."""


def secrets_file_path() -> Path:
    return Path(os.environ.get("VERILINK_ENV_FILE") or DEFAULT_SECRETS_FILE)


def load_secrets(path: Path | None = None) -> dict[str, str]:
    """Read the secrets file and check every required value is present and long enough."""
    path = path or secrets_file_path()
    if not path.is_file():
        raise ConfigError(
            f"Secrets file not found: {path}\n"
            "Create it with:  python -m scripts.generate_secrets"
        )
    values = {key: value for key, value in dotenv_values(path).items() if value}
    missing = [key for key in REQUIRED_SECRETS if key not in values]
    if missing:
        raise ConfigError(f"Missing required secret(s) in {path}: {', '.join(missing)}")
    weak = [key for key in REQUIRED_SECRETS if len(values[key]) < MIN_SECRET_LENGTH]
    if weak:
        raise ConfigError(f"Secret(s) too short (minimum {MIN_SECRET_LENGTH} characters): {', '.join(weak)}")
    check_fernet_key(values["FERNET_KEY"])
    return values


def check_fernet_key(key: str) -> None:
    """Fernet needs exactly 32 random bytes written in URL-safe base64."""
    try:
        valid = len(base64.urlsafe_b64decode(key.encode())) == 32
    except (binascii.Error, ValueError):
        valid = False
    if not valid:
        raise ConfigError("FERNET_KEY is not a valid key. Create one with: python -m scripts.generate_secrets")


def database_uri(url: str) -> str:
    """A relative SQLite path (for example sqlite:///instance/verilink.db) is read from the
    project folder, so the database always lands in one predictable, git-ignored place."""
    url = url.strip()
    prefix = "sqlite:///"
    if url.startswith(prefix) and not url.startswith(prefix + "/"):
        path = url[len(prefix):]
        if path and path != ":memory:" and not Path(path).is_absolute():
            return prefix + (PROJECT_ROOT / path).as_posix()
    return url


def build_config(values: dict[str, str]) -> dict:
    """Turn the secrets file into Flask settings. Secure defaults everywhere."""
    env = values.get("APP_ENV", "development").strip().lower()
    if env not in ENVIRONMENTS:
        raise ConfigError(f"APP_ENV must be one of {', '.join(ENVIRONMENTS)}")
    production = env == "production"
    base_url = values.get("APP_BASE_URL", "http://127.0.0.1:5000").strip().rstrip("/")
    parts = urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError("APP_BASE_URL must look like https://example.com")
    if production and parts.scheme != "https":
        raise ConfigError("APP_BASE_URL must use https:// in production")
    provider = (values.get("AI_PROVIDER") or "cloudflare").strip().lower()
    if provider not in ("cloudflare", "groq"):
        raise ConfigError("AI_PROVIDER must be cloudflare or groq (GitHub Models was retired on July 30, 2026)")
    ai_key = values.get("AI_API_KEY", "").strip() or (values.get("GROQ_API_KEY", "").strip() if provider == "groq" else "")
    # The account ID becomes part of the web address, so only the exact Cloudflare format is accepted.
    account_id = values.get("AI_ACCOUNT_ID", "").strip().lower()
    if account_id and not re.fullmatch(r"[0-9a-f]{32}", account_id):
        raise ConfigError("AI_ACCOUNT_ID must be the 32-character Cloudflare Account ID")
    return {
        "APP_ENV": env,
        # --- secrets (never logged, never shown) ---
        "SECRET_KEY": values["SECRET_KEY"],            # signs session cookies and CSRF tokens
        "PASSWORD_PEPPER": values["PASSWORD_PEPPER"],  # extra secret in every password hash (Step 6)
        "FERNET_KEY": values["FERNET_KEY"],            # encrypts 2FA secrets (Step 6)
        # --- database ---
        "SQLALCHEMY_DATABASE_URI": database_uri(values.get("DATABASE_URL", "")),  # empty = instance/verilink.db
        "SQLALCHEMY_TRACK_MODIFICATIONS": False,
        # --- fail securely: never show technical error details ---
        "DEBUG": False,
        "PROPAGATE_EXCEPTIONS": False,
        # --- limit request size to stop oversized uploads (SR-14, denial of service) ---
        "MAX_CONTENT_LENGTH": 64 * 1024,
        # --- cookies (SR-07) ---
        "SESSION_COOKIE_NAME": "__Host-verilink" if production else "verilink_session",
        "SESSION_COOKIE_HTTPONLY": True,     # JavaScript cannot read the cookie
        "SESSION_COOKIE_SECURE": production,  # sent over HTTPS only (the live site)
        "SESSION_COOKIE_SAMESITE": "Lax",    # not sent with cross-site form posts
        "REMEMBER_COOKIE_HTTPONLY": True,
        "REMEMBER_COOKIE_SECURE": production,
        "REMEMBER_COOKIE_SAMESITE": "Lax",
        "PERMANENT_SESSION_LIFETIME": timedelta(hours=12),  # absolute session limit
        "IDLE_TIMEOUT_MINUTES": 30,                         # signed out after 30 minutes without activity
        # --- sign-in protection (SR-02, SR-03) ---
        "MAX_FAILED_LOGINS": 5,
        "LOCKOUT_MINUTES": 15,
        "HIBP_ENABLED": values.get("HIBP_ENABLED", "true").lower() != "false",  # leaked-password check
        # --- CSRF (SR-11) ---
        "WTF_CSRF_TIME_LIMIT": 3600,
        "WTF_CSRF_SSL_STRICT": production,
        # --- rate limiting (SR-03) ---
        "RATELIMIT_STORAGE_URI": "memory://",
        "RATELIMIT_HEADERS_ENABLED": True,
        # --- the live server sits behind Nginx (trust exactly one proxy) ---
        "BEHIND_PROXY": production,
        "PREFERRED_URL_SCHEME": "https" if production else "http",
        # Links in emails are built from this fixed address, never from the request's Host header,
        # so a forged Host header cannot turn a reset link into a link to an attacker's site.
        "APP_BASE_URL": base_url,
        "TRUSTED_HOSTS": [parts.hostname] if production else None,  # other Host headers get 400
        "HSTS_ENABLED": production,
        # --- AI model: the trained file and its model card (fingerprint, cut-offs) ---
        "MODEL_DIR": values.get("MODEL_DIR") or str(PROJECT_ROOT / "ml" / "models"),
        # --- optional settings used in later steps ---
        # --- AI assistant: Cloudflare Workers AI (default) or Groq. Without a key, the assistant
        #     answers from VeriLink AI's own knowledge base (FR-27). ---
        "AI_PROVIDER": provider,
        "AI_API_KEY": ai_key,
        "AI_ACCOUNT_ID": account_id,                       # Cloudflare only
        "AI_MODEL": values.get("AI_MODEL", "").strip(),  # empty = the provider's default model
        "ASSISTANT_DAILY_LIMIT": int(values.get("ASSISTANT_DAILY_LIMIT") or 20),           # per user (FR-26)
        # Site-wide daily budget, kept below the provider's free limit
        # (Cloudflare: 10,000 free neurons a day, about 80-100 messages; Groq: 1,000 requests a day).
        "ASSISTANT_SITE_DAILY_LIMIT": int(values.get("ASSISTANT_SITE_DAILY_LIMIT") or (80 if provider == "cloudflare" else 800)),
        "MAIL_SERVER": values.get("MAIL_SERVER", ""),
        "MAIL_PORT": int(values.get("MAIL_PORT", "587") or 587),
        "MAIL_USERNAME": values.get("MAIL_USERNAME", ""),
        "MAIL_PASSWORD": values.get("MAIL_PASSWORD", ""),
        "MAIL_DEFAULT_SENDER": values.get("MAIL_DEFAULT_SENDER", ""),
    }


def testing_config(database_uri: str) -> dict:
    """Settings for automated tests: random throw-away secrets, a temporary database."""
    values = {key: secrets.token_urlsafe(48) for key in REQUIRED_SECRETS}
    values["FERNET_KEY"] = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
    values["APP_ENV"] = "testing"
    config = build_config(values)
    config.update(TESTING=True, SQLALCHEMY_DATABASE_URI=database_uri, RATELIMIT_ENABLED=False,
                  HIBP_ENABLED=False)  # tests never call outside services
    return config
