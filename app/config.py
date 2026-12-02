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

import os
import secrets
from datetime import timedelta
from pathlib import Path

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
    return values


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
        "IDLE_TIMEOUT_MINUTES": 30,                         # used from Step 6
        # --- CSRF (SR-11) ---
        "WTF_CSRF_TIME_LIMIT": 3600,
        "WTF_CSRF_SSL_STRICT": production,
        # --- rate limiting (SR-03) ---
        "RATELIMIT_STORAGE_URI": "memory://",
        "RATELIMIT_HEADERS_ENABLED": True,
        # --- the live server sits behind Nginx (trust exactly one proxy) ---
        "BEHIND_PROXY": production,
        "PREFERRED_URL_SCHEME": "https" if production else "http",
        "HSTS_ENABLED": production,
        # --- optional settings used in later steps ---
        "GROQ_API_KEY": values.get("GROQ_API_KEY", ""),
        "GROQ_MODEL": values.get("GROQ_MODEL", "openai/gpt-oss-120b"),
        "MAIL_SERVER": values.get("MAIL_SERVER", ""),
        "MAIL_PORT": int(values.get("MAIL_PORT", "587") or 587),
        "MAIL_USERNAME": values.get("MAIL_USERNAME", ""),
        "MAIL_PASSWORD": values.get("MAIL_PASSWORD", ""),
        "MAIL_DEFAULT_SENDER": values.get("MAIL_DEFAULT_SENDER", ""),
    }


def testing_config(database_uri: str) -> dict:
    """Settings for automated tests: random throw-away secrets, a temporary database."""
    values = {key: secrets.token_urlsafe(48) for key in REQUIRED_SECRETS}
    values["APP_ENV"] = "testing"
    config = build_config(values)
    config.update(TESTING=True, SQLALCHEMY_DATABASE_URI=database_uri, RATELIMIT_ENABLED=False)
    return config
