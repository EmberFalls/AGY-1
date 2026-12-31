"""Explainable 0-100 risk scorer with OWASP ASI tags and redacted character-offset highlights."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal

from interlock.core.canonicalize import PeelResult
from interlock.core.policy import PolicyEvaluation, RuleMatchResult
from interlock.core.redact import RedactionResult

RiskLevel = Literal["low", "medium", "high", "critical"]


@dataclass(frozen=True)
class HighlightSpan:
    """Character-offset highlight computed strictly on redacted text."""

    field: str
    excerpt: str
    start: int
    end: int
    label: str


@dataclass(frozen=True)
class RiskAssessment:
    """Final explainable risk score, band, tags, and UI highlight spans."""

    risk_score: int
    risk_level: RiskLevel
    owasp_tags: list[str]
    highlights: list[HighlightSpan]


_HIGHLIGHT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Encoded PowerShell command", re.compile(r"(?i)(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n;]*?(?:-encodedcommand|-enc|-e)\s+\S+")),
    ("Base64 pipe decode", re.compile(r"(?i)base64\s+(?:-d|--decode)")),
    ("Destructive shell operation", re.compile(r"(?i)(rm\s+-rf\s+/|downloadstring|\biex\b|mkfs|dd\s+if=)")),
    ("SQL destructive/stacked statement", re.compile(r"(?i)(;\s*\w+|\b(?:drop|truncate|alter|delete|xp_cmdshell)\b)")),
    ("Path traversal / anomaly", re.compile(r"(\.\.[\\/]|%2e%2e|\\\\[A-Za-z0-9_.\-]+\\|[A-Za-z0-9_.\-]+:[A-Za-z0-9_]+)")),
    ("Redacted secret token", re.compile(r"\[REDACTED:[A-Z0-9_]+\]")),
    ("Sensitive file reference", re.compile(r"(?i)(?:\.env\b|\.pem\b|\.key\b|id_rsa|credentials)")),
]


def _risk_level(score: int) -> RiskLevel:
    if score < 25:
        return "low"
    if score < 55:
        return "medium"
    if score < 80:
        return "high"
    return "critical"


def _collect_highlights(redacted_args: Any, prefix: str = "") -> list[HighlightSpan]:
    spans: list[HighlightSpan] = []
    if isinstance(redacted_args, str):
        field_name = prefix or "argument"
        for label, pattern in _HIGHLIGHT_PATTERNS:
            for match in pattern.finditer(redacted_args):
                start, end = match.span()
                spans.append(
                    HighlightSpan(
                        field=field_name,
                        excerpt=redacted_args[start:end][:120],
                        start=start,
                        end=end,
                        label=label,
                    )
                )
                if len(spans) >= 8:
                    return spans
    elif isinstance(redacted_args, dict):
        for key, value in redacted_args.items():
            child = f"{prefix}.{key}" if prefix else str(key)
            spans.extend(_collect_highlights(value, child))
            if len(spans) >= 8:
                return spans
    elif isinstance(redacted_args, list):
        for idx, item in enumerate(redacted_args):
            spans.extend(_collect_highlights(item, f"{prefix}[{idx}]"))
            if len(spans) >= 8:
                return spans
    return spans


def score_risk(
    tool: str,
    evaluation: PolicyEvaluation,
    peel_result: PeelResult,
    redaction_result: RedactionResult,
    client_id: str,
    extra_rules: list[RuleMatchResult] | None = None,
    taint_bonus: int = 0,
    velocity_bonus: int = 0,
) -> RiskAssessment:
    """Compute bounded additive 0-100 risk score, OWASP tags, and redacted highlights."""
    all_rules = list(evaluation.matched_rules) + (list(extra_rules) if extra_rules else [])

    raw_score = sum(r.weight for r in all_rules)

    # Obfuscation penalty: +25 per peel layer, capped at +40
    if peel_result.peel_trace:
        raw_score += min(40, 25 * len(peel_result.peel_trace))

    # Secret exposure penalty on outbound / shell tools
    if redaction_result.has_secrets and tool in {"http_request", "run_shell"}:
        raw_score += 20

    raw_score += max(0, taint_bonus)
    raw_score += max(0, velocity_bonus)

    # Unknown / anonymous client penalty
    if not client_id or client_id == "anonymous-agent":
        raw_score += 10

    bounded = min(100, max(0, raw_score))

    tags: set[str] = set()
    for rule in all_rules:
        tags.update(rule.owasp_tags)

    highlights = _collect_highlights(redaction_result.redacted)

    return RiskAssessment(
        risk_score=bounded,
        risk_level=_risk_level(bounded),
        owasp_tags=sorted(tags),
        highlights=highlights,
    )
