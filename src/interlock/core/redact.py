"""Deterministic secret and PII redactor for logs, previews, and audit storage."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RedactionHit:
    """Structured record of secrets/PII redacted from a field."""

    type: str
    field: str
    count: int


@dataclass(frozen=True)
class RedactionResult:
    """Result of recursively redacting an arbitrary value."""

    redacted: Any
    hits: list[RedactionHit]

    @property
    def total_hits(self) -> int:
        return sum(h.count for h in self.hits)

    @property
    def has_secrets(self) -> bool:
        return any(h.type != "email" for h in self.hits)


_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "[REDACTED:PEM_PRIVATE_KEY]",
    ),
    (
        "openai_api_key",
        re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{16,}\b"),
        "[REDACTED:OPENAI_API_KEY]",
    ),
    (
        "aws_access_key",
        re.compile(r"\bAKIA[0-9A-Z]{16,24}\b"),
        "[REDACTED:AWS_ACCESS_KEY]",
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
        "[REDACTED:JWT]",
    ),
    (
        "bearer_token",
        re.compile(r"(?i)(Authorization\s*:\s*Bearer\s+|Bearer\s+)[A-Za-z0-9._\-+/=]{12,}"),
        r"\1[REDACTED:BEARER_TOKEN]",
    ),
    (
        "url_credentials",
        re.compile(r"(https?://)([^:@/\s]+):([^@/\s]+)@"),
        r"\1[REDACTED:USER]:[REDACTED:PASSWORD]@",
    ),
    (
        "url_query_token",
        re.compile(
            r"(?i)([?&](?:api_?key|access_?token|token|secret|password|passwd|auth|key)=)([^&\s'\"]+)"
        ),
        r"\1[REDACTED:QUERY_SECRET]",
    ),
    (
        "env_secret",
        re.compile(
            r"(?im)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|API_KEY|SECRET_KEY|ACCESS_KEY|SECRET|TOKEN|AUTH_TOKEN))\s*=\s*(['\"]?)(?!\[REDACTED:)([^\s'\"&;]+)\2"
        ),
        r"\1=[REDACTED:ENV_SECRET]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED:EMAIL]",
    ),
]


def _redact_string(text: str, field_name: str, counter: dict[tuple[str, str], int]) -> str:
    result = text
    for secret_type, pattern, replacement in _PATTERNS:
        new_result, count = pattern.subn(replacement, result)
        if count > 0:
            key = (secret_type, field_name)
            counter[key] = counter.get(key, 0) + count
            result = new_result
    return result


def _redact_obj(obj: Any, field_path: str, counter: dict[tuple[str, str], int]) -> Any:
    if isinstance(obj, str):
        return _redact_string(obj, field_path or "value", counter)
    if isinstance(obj, dict):
        return {
            k: _redact_obj(v, f"{field_path}.{k}" if field_path else str(k), counter)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [
            _redact_obj(item, f"{field_path}[{idx}]", counter)
            for idx, item in enumerate(obj)
        ]
    if isinstance(obj, tuple):
        return [
            _redact_obj(item, f"{field_path}[{idx}]", counter)
            for idx, item in enumerate(obj)
        ]
    return obj


def redact_value(obj: Any, field_name: str = "") -> RedactionResult:
    """Recursively redact secrets and PII from strings, dicts, and lists."""
    counter: dict[tuple[str, str], int] = {}
    redacted = _redact_obj(obj, field_name, counter)
    hits = [
        RedactionHit(type=secret_type, field=fld, count=count)
        for (secret_type, fld), count in sorted(counter.items())
    ]
    return RedactionResult(redacted=redacted, hits=hits)
