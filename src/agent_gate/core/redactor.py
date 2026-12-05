"""Pure recursive PII and credential redactor for audit logging."""

import re
from typing import Any

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_PATTERNS = (
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "credit_card",
    "ssn",
)

_STRING_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Bearer tokens (must run before generic patterns)
    re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    # Common API key prefixes (OpenAI/Stripe sk-, GitHub ghp_, Google AIza)
    re.compile(r"\bsk-[A-Za-z0-9_\-]{4,}"),
    re.compile(r"\bghp_[A-Za-z0-9]{4,}"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{4,}"),
    # Email addresses
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    # US SSN (XXX-XX-XXXX)
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    # Phone numbers (+1-555-123-4567, (555) 123-4567, 555-123-4567, +15551234567)
    re.compile(
        r"(?:\+\d{1,3}[\s.-]?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b"
        r"|\(\d{3}\)\s*\d{3}[\s.-]\d{4}\b"
        r"|\b\d{3}[\s.-]\d{3}[\s.-]\d{4}\b)"
    ),
)


def _is_sensitive_key(key: str) -> bool:
    """Return True if a dictionary key matches a known credential/PII pattern."""
    lowered = key.lower()
    return any(pattern in lowered for pattern in _SENSITIVE_KEY_PATTERNS)


def _redact_string(value: str) -> str:
    """Replace sensitive substrings inside a string value with [REDACTED]."""
    redacted = value
    for pattern in _STRING_PATTERNS:
        redacted = pattern.sub(REDACTED, redacted)
    return redacted


def redact_pii(data: Any) -> Any:
    """Return a deep copy of data with sensitive keys and PII/secret patterns redacted."""
    if isinstance(data, dict):
        return {
            key: (REDACTED if isinstance(key, str) and _is_sensitive_key(key) else redact_pii(val))
            for key, val in data.items()
        }
    if isinstance(data, list):
        return [redact_pii(item) for item in data]
    if isinstance(data, tuple):
        return tuple(redact_pii(item) for item in data)
    if isinstance(data, str):
        return _redact_string(data)
    return data
