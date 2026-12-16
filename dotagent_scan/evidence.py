"""Secret patterns and evidence sanitizing.

Every string that reaches output passes through `sanitize` (evidence) or
`escape_invisible` (other fields), so secrets are redacted and invisible
characters are shown as \\uXXXX escapes instead of being printed raw.
"""

from __future__ import annotations

import re
import unicodedata

MAX_EVIDENCE = 120

TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Anthropic key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI project key", re.compile(r"sk-proj-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI key", re.compile(r"\bsk-[A-Za-z0-9]{20,}")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}")),
    ("Slack token", re.compile(r"\bxox[abpr]-[A-Za-z0-9\-]{10,}")),
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}")),
    ("Bearer token", re.compile(r"\bBearer\s+([A-Za-z0-9._~+/=\-]{20,})")),
)

# A key whose name says it holds a secret. Word-bounded so MAX_TOKENS or
# TOKENIZER do not match.
SECRET_KEY_NAME = re.compile(
    r"(?:^|[_\-.])(?:TOKEN|SECRET|PASSWORD|PASSWD|API[_\-]?KEY|APIKEY|ACCESS[_\-]?KEY)(?:[_\-.]|$)",
    re.IGNORECASE,
)
# Key names that hold a location or setting, not the secret itself.
NON_SECRET_KEY_SUFFIX = re.compile(
    r"[_\-.](?:FILE|PATH|URL|URI|DIR|ENV|NAME|HEADER|TYPE|ID|LIMIT|COUNT)$", re.IGNORECASE
)

ENV_REFERENCE = re.compile(
    r"\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{env:[^}]+\}|\{\{[^}]+\}\}"
)
PLACEHOLDER = re.compile(
    r"^<.*>$|^\[.*\]$|your[_\-\s]|_here\b|-here\b|xxxx|placeholder|changeme|change[_\-]me|replace|example|dummy|redacted|\*\*\*",
    re.IGNORECASE,
)

INLINE_KEY_VALUE = re.compile(
    r"((?:TOKEN|SECRET|PASSWORD|API[_\-]?KEY)[A-Za-z0-9_\-]*\s*[=:]\s*[\"']?)([^\s\"'&]{12,})",
    re.IGNORECASE,
)


def redact(value: str) -> str:
    return f"{value[:4]}****({len(value)} chars)"


def is_reference(value: str) -> bool:
    return bool(ENV_REFERENCE.search(value))


def looks_like_placeholder(value: str) -> bool:
    return bool(PLACEHOLDER.search(value)) or len(set(value)) <= 2


def find_tokens(value: str) -> list[tuple[str, str]]:
    """Known-format secrets in value, as (kind, secret) pairs."""
    found = []
    for kind, pattern in TOKEN_PATTERNS:
        for m in pattern.finditer(value):
            secret = m.group(m.lastindex or 0)
            if is_reference(secret) or looks_like_placeholder(secret):
                continue
            if any(secret in s or s in secret for _, s in found):
                continue
            found.append((kind, secret))
    return found


# Variation selectors and Hangul fillers render as nothing but are letters or marks, not format chars.
BLANK_RENDERING = re.compile("[\ufe00-\ufe0f\U000E0100-\U000E01EF\u115f\u1160\u3164\uffa0]")


def _is_invisible(ch: str) -> bool:
    cp = ord(ch)
    if ch in "\t\n":
        return False
    if cp < 0x20 or cp == 0x7F or BLANK_RENDERING.match(ch):
        return True
    return unicodedata.category(ch) in ("Cf", "Cc", "Co", "Cn", "Zl", "Zp")


def escape_invisible(text: str) -> str:
    out = []
    for ch in text:
        if _is_invisible(ch):
            cp = ord(ch)
            out.append(f"\\u{cp:04X}" if cp <= 0xFFFF else f"\\U{cp:08X}")
        else:
            out.append(ch)
    return "".join(out)


def redact_inline(text: str) -> str:
    for _, secret in find_tokens(text):
        text = text.replace(secret, redact(secret))
    return INLINE_KEY_VALUE.sub(
        lambda m: m.group(1) + (m.group(2) if is_reference(m.group(2)) else redact(m.group(2))),
        text,
    )


def sanitize(text: str) -> str:
    text = " ".join(redact_inline(text).split())
    text = escape_invisible(text)
    if len(text) > MAX_EVIDENCE:
        text = text[: MAX_EVIDENCE - 3] + "..."
    return text
