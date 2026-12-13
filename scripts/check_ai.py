"""
VeriLink AI: check that the AI assistant's service is reachable (laptop or server).

Run from the project folder:   python -m scripts.check_ai

It reads the same secrets file as the website and makes ONE tiny test request.
It never prints the key itself: only whether it is set and whether it looks like the right kind.
"""

from __future__ import annotations

import sys

from app import create_app
from app.assistant.llm_client import PROVIDERS, AssistantUnavailable, complete, valid_account_id

EXPECTED_PREFIX = {"groq": "gsk_"}  # Cloudflare tokens have no fixed prefix


def main() -> int:
    app = create_app()
    config = app.config
    provider, key, model = config["AI_PROVIDER"], config["AI_API_KEY"], config["AI_MODEL"]
    account_id = config["AI_ACCOUNT_ID"]
    print(f"AI provider : {provider} ({PROVIDERS[provider]['name']})")
    print(f"Model       : {model or PROVIDERS[provider]['model']} {'(default)' if not model else ''}")
    print(f"Key set     : {'yes' if key else 'NO - add AI_API_KEY to the secrets file'}")
    if key:
        prefix = EXPECTED_PREFIX.get(provider, "")
        looks_right = key.startswith(prefix)
        print(f"Key format  : {'looks right' if looks_right else f'unexpected - a {provider} key should start with {prefix}'}"
              f" ({len(key)} characters)")
        if key != key.strip() or any(ch in key for ch in "\"' "):
            print("Key warning : the key contains spaces or quotes - remove them")
    if PROVIDERS[provider]["needs_account_id"]:
        print(f"Account ID  : {'looks right' if valid_account_id(account_id) else 'NO - add the 32-character AI_ACCOUNT_ID'}")
    print("Test call   : ", end="", flush=True)
    try:
        with app.app_context():
            reply = complete([{"role": "user", "content": "Reply with exactly: VeriLink test OK"}],
                             provider, key, model, account_id)
        print(f"WORKING - the service replied: {reply.strip()[:80]}")
        return 0
    except AssistantUnavailable as problem:
        print(f"FAILED - {problem}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
