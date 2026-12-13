"""
VeriLink AI: the only code that talks to the language-model service.

Two providers are supported, chosen with AI_PROVIDER in the secrets file:
- "cloudflare" (default): Cloudflare Workers AI, model @cf/openai/gpt-oss-120b. Free plan with no
  card; Cloudflare keeps no prompts (zero data retention) and does not train on them. Needs an API
  token allowed to use Workers AI only (least privilege) and the Cloudflare account ID.
- "groq": Groq, the same model family, with a Groq API key (kept as a second option).
Both use the same OpenAI-style chat format, so the guardrails do not change.
(GitHub Models, tried first, was retired by GitHub on July 30, 2026.)

Security rules for every call:
- HTTPS to one fixed address per provider; the key is sent in a header and never logged.
- The Cloudflare account ID must be exactly 32 hexadecimal characters before it is placed in the
  address, so a wrong or tampered setting can never change where messages are sent.
- No user name, email or user id is sent (data minimisation).
- Short timeout and a size-capped reply, so a slow or broken service can never hang the
  website (OWASP LLM10 Unbounded Consumption).
"""

from __future__ import annotations

import json
import re
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

PROVIDERS = {
    "cloudflare": {
        "name": "Cloudflare Workers AI",
        "url": "https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1/chat/completions",
        "model": "@cf/openai/gpt-oss-120b",
        "options": {"max_tokens": 1500, "reasoning_effort": "low"},
        "needs_account_id": True,
    },
    "groq": {
        "name": "Groq",
        "url": "https://api.groq.com/openai/v1/chat/completions",
        "model": "openai/gpt-oss-120b",
        "options": {"max_completion_tokens": 1500, "reasoning_effort": "low", "include_reasoning": False},
        "needs_account_id": False,
    },
}
ACCOUNT_ID_FORMAT = re.compile(r"[0-9a-f]{32}")
TIMEOUT_SECONDS = 25
MAX_RESPONSE_BYTES = 200_000


class AssistantUnavailable(RuntimeError):
    """The AI service could not answer (not configured, network problem, error reply)."""


class AssistantBusy(AssistantUnavailable):
    """The AI service's own rate limit was reached; try again later."""


def valid_account_id(value: str) -> bool:
    return bool(ACCOUNT_ID_FORMAT.fullmatch(value or ""))


def build_request(messages: list[dict], provider: str, api_key: str, model: str = "",
                  account_id: str = "") -> Request:
    settings = PROVIDERS[provider]
    url = settings["url"]
    if settings["needs_account_id"]:
        if not valid_account_id(account_id):
            raise AssistantUnavailable("not configured (AI_ACCOUNT_ID must be the 32-character Cloudflare account ID)")
        url = url.format(account_id=account_id)
    body = {"model": model or settings["model"], "messages": messages, "temperature": 0.3, **settings["options"]}
    return Request(url, data=json.dumps(body).encode("utf-8"), method="POST", headers={
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "VeriLink-AI",
    })


def _explain_http_error(error: HTTPError, provider: str) -> str:
    """A short reason for the server log (never the key, never the user's question)."""
    hints = {401: "the API key or token was refused (check AI_API_KEY; a Cloudflare token needs Workers AI permission)",
             403: "the key or token is not allowed to use this model or account (check AI_ACCOUNT_ID)",
             404: "unknown model or account (check AI_MODEL and AI_ACCOUNT_ID)", 400: "the request was rejected"}
    try:
        detail = error.read(500).decode("utf-8", "replace").replace("\n", " ")
    except OSError:
        detail = ""
    return f"{PROVIDERS[provider]['name']} answered {error.code}: {hints.get(error.code, 'error')}. {detail[:300]}"


def complete(messages: list[dict], provider: str, api_key: str, model: str = "", account_id: str = "") -> str:
    if provider not in PROVIDERS:
        raise AssistantUnavailable("unknown provider")
    if not api_key:
        raise AssistantUnavailable("not configured")
    request = build_request(messages, provider, api_key, model, account_id)
    name = PROVIDERS[provider]["name"]
    try:
        # Reviewed for Bandit B310: fixed https:// addresses from PROVIDERS only.
        with urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # nosec B310
            body = response.read(MAX_RESPONSE_BYTES)
            status, content_type = response.status, response.headers.get("Content-Type", "?")
            host = response.geturl().split("/")[2] if "//" in response.geturl() else "?"
    except HTTPError as error:
        if error.code == 429:
            raise AssistantBusy(f"{name} rate limit reached") from None
        raise AssistantUnavailable(_explain_http_error(error, provider)) from None
    except (URLError, TimeoutError, OSError) as error:
        raise AssistantUnavailable(f"{name} could not be reached ({error.__class__.__name__})") from None
    try:
        data = json.loads(body)
    except ValueError:
        # A web page instead of data usually means the address is wrong or the service was retired.
        raise AssistantUnavailable(f"{name} sent a reply that is not JSON "
                                   f"(HTTP {status}, {content_type.split(';')[0]}, from {host})") from None
    try:
        content = data["choices"][0]["message"].get("content") or ""
    except (KeyError, IndexError, TypeError, AttributeError):
        raise AssistantUnavailable("unexpected reply format") from None
    if not content.strip():
        raise AssistantUnavailable("empty reply")
    return content
