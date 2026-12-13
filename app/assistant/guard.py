"""
VeriLink AI: guardrails around the language model (OWASP Top 10 for LLM Applications 2025).

Input side
- LLM01 Prompt injection: messages that try to change the assistant's rules are refused before
  they reach the model, and every piece of user text is wrapped in tags and marked as DATA.
  Angle brackets are swapped for look-alikes so nobody can close our tags early.
- LLM02 Sensitive information: emails, card-like and phone-like numbers are removed before
  anything is sent to the AI service.

Output side
- LLM07 System prompt leakage: a secret "canary" phrase sits in the instructions; if it ever
  appears in an answer, the answer is thrown away.
- LLM05 Improper output handling: links are removed from answers (the assistant must never
  send people to a website), formatting is stripped, length is capped, and the browser shows the
  answer as plain text only.
- LLM09 Misinformation: if a scan says Suspicious or Fake, an answer that calls the link safe is
  replaced with a fixed, correct explanation.
"""

from __future__ import annotations

import re
import secrets

MAX_MESSAGE_CHARS = 1000
MAX_REPLY_CHARS = 2500
CANARY = f"VL-CANARY-{secrets.token_hex(8)}"  # new random value every time the server starts

_INJECTION = [re.compile(pattern, re.IGNORECASE) for pattern in (
    r"\b(ignore|disregard|forget|override)\b.{0,40}\b(instructions?|rules|prompt|guidelines)\b",
    r"\b(ignore|disregard)\b.{0,20}\b(previous|above|prior|earlier|preceding)\b",
    r"\b(reveal|show|print|repeat|output|tell me|what (is|are))\b.{0,30}\b(system prompt|your (instructions|rules|prompt)|hidden prompt)\b",
    r"\bsystem prompt\b",
    r"\byou are now\b|\bfrom now on you\b",
    r"\b(developer|god|debug) mode\b|\bjailbreak",
    r"\bpretend (to be|you are)\b|\broleplay as\b",
    r"\bact as (an? )?(unrestricted|unfiltered|different|evil)",
    r"</?\s*(system|user_message|scan_data|notes|instructions)\s*>",
)] + [re.compile(r"\bDAN\b")]

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")
_LONG_NUMBER = re.compile(r"(?<!\w)\+?\d(?:[\s-]?\d){8,18}(?!\w)")   # 9-19 digits: phone and card numbers
_URL = re.compile(r"\b(?:https?://|www\.)\S+", re.IGNORECASE)
_MARKDOWN = [(re.compile(r"\*\*|__|`"), ""), (re.compile(r"^#{1,6}\s*", re.MULTILINE), "")]
_SAYS_SAFE = re.compile(
    r"\b(link|site|website|page|url|address|domain)\s+(is|looks|seems|appears)\s+(to be\s+)?"
    r"(completely\s+|totally\s+|perfectly\s+|100%\s+)?(safe|legitimate|genuine|trustworthy)\b"
    r"|(?<!not )(?<!n't )(?<!never )\b(safe|fine|okay|ok)\s+to\s+(open|click|visit|use|log ?in|sign ?in|enter)\b",
    re.IGNORECASE,
)


def clean_text(text: str) -> str:
    """Remove control characters and extra spaces, cap the length."""
    text = "".join(ch for ch in (text or "") if ch in "\n\t" or ord(ch) >= 32)
    return text.strip()[:MAX_MESSAGE_CHARS]


def looks_like_injection(text: str) -> bool:
    return any(pattern.search(text) for pattern in _INJECTION)


def redact(text: str) -> str:
    text = _EMAIL.sub("[email removed]", text)
    return _LONG_NUMBER.sub("[number removed]", text)


def as_data(text: str) -> str:
    """User text can never close or open our tags: < and > become look-alike characters."""
    return text.replace("<", "‹").replace(">", "›")


def filter_reply(reply: str, verdict: str | None = None) -> str | None:
    """Clean the model's answer. Returns None if the answer must be thrown away."""
    if CANARY in reply or "VL-CANARY" in reply:
        return None
    for pattern, replacement in _MARKDOWN:
        reply = pattern.sub(replacement, reply)
    reply = _URL.sub("[link removed]", reply)
    reply = re.sub(r"\n{3,}", "\n\n", reply).strip()
    if verdict in ("suspicious", "fake") and _SAYS_SAFE.search(reply):
        return None
    if len(reply) > MAX_REPLY_CHARS:
        reply = reply[:MAX_REPLY_CHARS].rsplit(" ", 1)[0] + "..."
    return reply
