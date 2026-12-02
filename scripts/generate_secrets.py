"""
VeriLink AI: create the secrets file OUTSIDE the project folder.

Run from the project folder:   python -m scripts.generate_secrets

What it does (SR-19):
- Creates  <Projects>\\VeriLink-secrets\\.env  (or the path in VERILINK_ENV_FILE).
- Fills in strong random values for SECRET_KEY, PASSWORD_PEPPER and FERNET_KEY using
  Python's `secrets` module (a cryptographically secure random generator).
- NEVER prints the values, so they cannot leak through the screen, screenshots or logs.
- NEVER overwrites an existing value: changing the pepper would break every password,
  and changing the Fernet key would break every 2FA secret. Only missing or empty keys are filled.
- Locks the file so only your own account can read it (Windows: icacls; Linux: chmod 600).
"""

from __future__ import annotations

import base64
import getpass
import os
import secrets
# subprocess is used only to run Windows icacls with a fixed argument list (reviewed for Bandit).
import subprocess  # nosec B404
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SECRETS_FILE = PROJECT_ROOT.parent / "VeriLink-secrets" / ".env"


def new_values() -> dict[str, str]:
    return {
        "APP_ENV": "development",
        "SECRET_KEY": secrets.token_urlsafe(48),
        "PASSWORD_PEPPER": secrets.token_urlsafe(48),
        "FERNET_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),  # Fernet key format
    }


def restrict_permissions(path: Path) -> str:
    """Allow only the current user to read or write the secrets file and its folder."""
    if os.name == "nt":
        user = os.environ.get("USERNAME") or getpass.getuser()
        # /inheritance:r removes inherited access; /grant:r gives only this user full control.
        # (OI)(CI) on the folder makes any new file inside it private to this user too.
        # Reviewed: fixed command, no shell, no outside input, so Bandit B603/B607 do not apply.
        for target, grant in ((path.parent, f"{user}:(OI)(CI)F"), (path, f"{user}:F")):
            subprocess.run(  # nosec B603, B607
                ["icacls", str(target), "/inheritance:r", "/grant:r", grant],
                check=True, capture_output=True,
            )
        return f"locked to Windows user '{user}' (icacls)"
    os.chmod(path.parent, 0o700)
    os.chmod(path, 0o600)
    return "locked with chmod 600 (owner only)"


def main() -> int:
    path = Path(os.environ.get("VERILINK_ENV_FILE") or DEFAULT_SECRETS_FILE)
    if path.resolve().is_relative_to(PROJECT_ROOT):
        print("Refusing: the secrets file must be OUTSIDE the project folder.")
        return 1
    path.parent.mkdir(parents=True, exist_ok=True)

    fresh = new_values()
    lines = path.read_text(encoding="utf-8").splitlines() if path.is_file() else [
        "# VeriLink AI secrets. Keep this file private. Never upload, paste or share it."
    ]
    present, added = set(), []
    for number, line in enumerate(lines):
        key, sep, value = line.partition("=")
        key = key.strip()
        if not sep or key.startswith("#"):
            continue
        if key in fresh and not value.strip():  # listed but empty (for example copied from .env.example)
            lines[number] = f"{key}={fresh[key]}"
            added.append(key)
        present.add(key)
    for key, value in fresh.items():
        if key not in present:
            lines.append(f"{key}={value}")
            added.append(key)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    try:
        how = restrict_permissions(path)
    except (OSError, subprocess.CalledProcessError) as exc:
        how = f"could NOT change permissions ({exc.__class__.__name__}); please restrict access manually"

    print(f"Secrets file: {path}")
    print(f"Added: {', '.join(added) if added else 'nothing (all keys already present, none changed)'}")
    print(f"Permissions: {how}")
    print("The secret values were not displayed on purpose.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
