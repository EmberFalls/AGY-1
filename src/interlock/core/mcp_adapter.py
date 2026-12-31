"""Stateless MCP (2026-07-28) envelope models and protocol/audience checks."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from interlock.core.policy import RuleMatchResult

SUPPORTED_PROTOCOL_VERSION = "2026-07-28"


class ProtocolVersionError(ValueError):
    """Raised when _meta.protocolVersion is missing or unsupported."""


class McpMeta(BaseModel):
    """Stateless per-call metadata carried on every MCP 2026-07-28 tool invocation."""

    protocolVersion: str = SUPPORTED_PROTOCOL_VERSION
    clientId: str = "anonymous-agent"
    traceId: str | None = None
    capabilities: list[str] = Field(default_factory=lambda: ["tools.call"])
    oauthAudience: str = "interlock://local"
    approvalHandle: str | None = None


class InterceptRequest(BaseModel):
    """Stateless tool invocation request intercepted by Interlock."""

    tool: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    meta: McpMeta = Field(default_factory=McpMeta, alias="_meta")

    model_config = {"populate_by_name": True}


class MatchedRuleResponse(BaseModel):
    rule_id: str
    action: Literal["allow", "approve", "deny"]
    weight: int
    owasp_tags: list[str]
    reason: str


class HighlightResponse(BaseModel):
    field: str
    excerpt: str
    start: int
    end: int
    label: str


class PeelStepResponse(BaseModel):
    field: str
    layer: str
    preview: str


class RedactionHitResponse(BaseModel):
    type: str
    field: str
    count: int


class ApprovalSummaryResponse(BaseModel):
    approval_id: str
    approval_handle: str | None = None
    status: Literal["pending", "approved", "denied", "expired", "executed"]
    expires_at: str
    requires_confirmation_code: bool = False
    confirmation_hint: str | None = None
    confirmation_code: str | None = None


class InterceptResponse(BaseModel):
    request_id: str
    decision: Literal["allow", "approve", "deny"]
    status: Literal["executed", "pending_approval", "denied"]
    risk_score: int
    risk_level: Literal["low", "medium", "high", "critical"]
    owasp_tags: list[str]
    matched_rules: list[MatchedRuleResponse]
    highlights: list[HighlightResponse]
    peel_trace: list[PeelStepResponse]
    redacted_arguments: dict[str, Any]
    redaction_hits: list[RedactionHitResponse]
    approval: ApprovalSummaryResponse | None = None
    execution_result: dict[str, Any] | None = None
    audit_seq: int
    audit_hash: str
    latency_ms: float


def validate_protocol_and_audience(
    meta: McpMeta,
    allowed_audiences: list[str],
) -> RuleMatchResult | None:
    """Reject unsupported protocol versions (400) and flag audience mismatches (ASI03 deny)."""
    if meta.protocolVersion != SUPPORTED_PROTOCOL_VERSION:
        raise ProtocolVersionError(
            f"Unsupported MCP protocolVersion '{meta.protocolVersion}'. "
            f"Expected '{SUPPORTED_PROTOCOL_VERSION}'."
        )
    if not meta.clientId or not meta.clientId.strip():
        meta.clientId = "anonymous-agent"
    if meta.oauthAudience not in allowed_audiences:
        return RuleMatchResult(
            rule_id="deny-oauth-audience-mismatch",
            action="deny",
            weight=80,
            owasp_tags=["ASI03"],
            reason=(
                f"OAuth audience '{meta.oauthAudience}' is not permitted by policy "
                f"(allowed: {allowed_audiences})."
            ),
            mutating=False,
        )
    return None
