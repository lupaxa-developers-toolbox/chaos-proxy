"""Hide credentials from logs and status output."""

from __future__ import annotations

from collections.abc import Mapping

REDACTED = "***"
_SENSITIVE = {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key"}
_HINTS = ("token", "secret", "password", "api-key", "apikey")


def is_sensitive(name: str) -> bool:
    lowered = name.lower()
    return lowered in _SENSITIVE or any(hint in lowered for hint in _HINTS)


def redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a copy with sensitive header values replaced."""
    redacted: dict[str, str] = {}
    for key, value in headers.items():
        redacted[key] = REDACTED if is_sensitive(key) else value
    return redacted


def redact_mapping(values: Mapping[str, object]) -> dict[str, object]:
    """Redact nested header maps stored on log events."""
    cleaned: dict[str, object] = {}
    for key, value in values.items():
        if key in {"headers", "response_headers"} and isinstance(value, Mapping):
            cleaned[key] = redact_headers({str(item): str(contents) for item, contents in value.items()})
        elif is_sensitive(key) and isinstance(value, str):
            cleaned[key] = REDACTED
        else:
            cleaned[key] = value
    return cleaned
