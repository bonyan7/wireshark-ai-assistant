"""Best-effort redaction for packet text before it leaves the machine.

This is a safety aid, not a guarantee.  It targets the most common credential
and token patterns found in captures.  Users can disable it in config.json,
but doing so sends more packet content to the configured model provider.
"""

from __future__ import annotations

import re

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(?im)^(\s*(?:authorization|proxy-authorization)\s*:\s*)(.+)$"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?im)^(\s*(?:cookie|set-cookie)\s*:\s*)(.+)$"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"
        ),
        r"\1 [REDACTED]",
    ),
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|pass|secret|client_secret|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?id)\b(\s*[=:]\s*)([^\s&;,\"']{3,})"
        ),
        r"\1\2[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)(.*?)(-----END [A-Z0-9 ]*PRIVATE KEY-----)",
            re.DOTALL,
        ),
        r"\1\n[REDACTED]\n\3",
    ),
    (
        re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"),
        "[REDACTED-EMAIL]",
    ),
    (
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        "[REDACTED-NUMBER]",
    ),
)


def redact_text(text: str, enabled: bool = True) -> str:
    if not enabled or not text:
        return text
    result = text
    for pattern, replacement in SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def truncate_text(text: str, limit: int, suffix: str = "\n...[truncated]") -> str:
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    return text[: max(0, limit - len(suffix))] + suffix
