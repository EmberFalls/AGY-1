"""InterlockEngine: wires F1-F5 into a single deterministic pre-action firewall pipeline."""

from __future__ import annotations

import secrets
import time
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Any

from interlock.core.approvals import ApprovalError, ApprovalRecord, ApprovalStore
from interlock.core.audit import AuditLedger
from interlock.core.canonicalize import canonicalize_json, peel_arguments
from interlock.core.context import ContextStore
from interlock.core.executors import OfflineToolExecutor, ToolAdapter
from interlock.core.mcp_adapter import (
    ApprovalSummaryResponse,
    HighlightResponse,
    InterceptRequest,
    InterceptResponse,
    MatchedRuleResponse,
    PeelStepResponse,
    RedactionHitResponse,
    validate_protocol_and_audience,
)
from interlock.core.policy import (
    ACTION_PRECEDENCE,
    LoadedPolicy,
    RuleMatchResult,
    evaluate_policy,
)
from interlock.core.redact import redact_value
from interlock.core.risk import score_risk

Clock = Callable[[], float]
DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent.parent.parent / "policies" / "default.yaml"


def _percentile(samples: list[float], pct: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    idx = int(round((pct / 100.0) * (len(ordered) - 1)))
    return round(ordered[idx], 2)


class InterlockEngine:
    """Orchestrates canonicalization, peeling, redaction, policy, context, approvals, audit, and execution."""

    def __init__(
        self,
        *,
        db_path: Path,
        policy_path: Path | None = None,
        workspace_root: Path | None = None,
        hmac_secret: bytes | None = None,
        clock: Clock | None = None,
        executor: ToolAdapter | None = None,
        demo_mode: bool = True,
    ) -> None:
        self.db_path = db_path
        self.policy_path = policy_path if policy_path is not None else DEFAULT_POLICY_PATH
        self.policy = LoadedPolicy.from_yaml_file(self.policy_path)
        self.workspace_root = (
            workspace_root
            if workspace_root is not None
            else Path(self.policy.config.workspace_root).resolve()
        )
        self._clock: Clock = clock if clock is not None else time.time
        self.demo_mode = demo_mode

        self.context = ContextStore(db_path, clock=self._clock)
        self.approvals = ApprovalStore(
            db_path,
            hmac_secret=hmac_secret,
            clock=self._clock,
            default_ttl_seconds=self.policy.config.approval_ttl_seconds,
            high_risk_confirm_threshold=self.policy.config.high_risk_confirm_threshold,
        )
        self.audit = AuditLedger(db_path, clock=self._clock)
        self.executor: ToolAdapter = executor if executor is not None else OfflineToolExecutor()

        # In-memory operational telemetry (resets on restart)
        self._latencies_ms: deque[float] = deque(maxlen=500)
        self._total_requests = 0
        self._allowed = 0
        self._pending_approval = 0
        self._denied = 0
        self._executed_via_approval = 0
        self._redaction_hits = 0
        self.last_scorecard: dict[str, Any] | None = None

    def intercept(self, request: InterceptRequest) -> InterceptResponse:
        """Process a stateless MCP 2026-07-28 tool invocation through the full firewall."""
        start = time.perf_counter()
        request_id = f"req_{secrets.token_hex(8)}"
        meta = request.meta
        tool = request.tool
        raw_args = request.arguments

        # Validate MCP protocol version (raises ProtocolVersionError -> 400) and audience (ASI03 deny)
        audience_violation = validate_protocol_and_audience(meta, self.policy.config.allowed_audiences)

        # Stage 1 & 2: Canonicalize + Multi-pass peel
        _, canonical_hash = canonicalize_json(raw_args)
        peel_result = peel_arguments(tool, raw_args)

        # Stage 3: Redact both raw arguments and peel trace previews
        redaction_raw = redact_value(raw_args)
        redaction_peeled = redact_value(peel_result.peeled_arguments)
        has_secrets = redaction_raw.has_secrets or redaction_peeled.has_secrets

        safe_peel_trace = [
            PeelStepResponse(
                field=step.field,
                layer=step.layer,
                preview=str(redact_value(step.preview).redacted),
            )
            for step in peel_result.peel_trace
        ]

        # If an approval handle is supplied, verify & atomically consume first (single-use ticket)
        if meta.approvalHandle is not None:
            try:
                consumed = self.approvals.verify_and_consume(
                    handle=meta.approvalHandle,
                    tool=tool,
                    client_id=meta.clientId,
                    canonical_args_hash=canonical_hash,
                    peeled_args_hash=peel_result.peeled_args_hash,
                    policy_hash=self.policy.policy_hash,
                )
            except ApprovalError as exc:
                self.audit.append(
                    event_type="approval_violation",
                    decision="deny",
                    risk_score=90,
                    owasp_tags=["ASI09"],
                    request_id=request_id,
                    tool=tool,
                    client_id=meta.clientId,
                    trace_id=meta.traceId,
                    canonical_args_hash=canonical_hash,
                    policy_hash=self.policy.policy_hash,
                    redacted_payload={
                        "error_code": exc.code,
                        "reason": exc.message,
                        "arguments": redaction_raw.redacted,
                    },
                )
                raise

            # Execute approved call and audit it
            exec_result = self.executor.execute(tool, raw_args)
            safe_exec_result = redact_value(exec_result).redacted
            self.context.detect_and_record_taint(
                meta.traceId,
                tool,
                raw_args,
                has_secrets,
                str(safe_exec_result),
            )
            latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
            self._latencies_ms.append(latency_ms)
            self._total_requests += 1
            self._executed_via_approval += 1
            self._redaction_hits += redaction_raw.total_hits

            audit_entry = self.audit.append(
                event_type="intercept",
                decision="allow",
                risk_score=consumed.risk_score,
                owasp_tags=consumed.owasp_tags,
                request_id=request_id,
                tool=tool,
                client_id=meta.clientId,
                trace_id=meta.traceId,
                canonical_args_hash=canonical_hash,
                policy_hash=self.policy.policy_hash,
                redacted_payload={
                    "status": "executed",
                    "via_approval_id": consumed.approval_id,
                    "arguments": redaction_raw.redacted,
                },
            )

            return InterceptResponse(
                request_id=request_id,
                decision="allow",
                status="executed",
                risk_score=consumed.risk_score,
                risk_level="low" if consumed.risk_score < 25 else "medium" if consumed.risk_score < 55 else "high" if consumed.risk_score < 80 else "critical",
                owasp_tags=consumed.owasp_tags,
                matched_rules=[
                    MatchedRuleResponse(
                        rule_id="approval-handle-consumed",
                        action="allow",
                        weight=0,
                        owasp_tags=consumed.owasp_tags,
                        reason=f"Executed using single-use approval ticket {consumed.approval_id}.",
                    )
                ],
                highlights=[HighlightResponse(**h) for h in consumed.highlights],
                peel_trace=safe_peel_trace,
                redacted_arguments=redaction_raw.redacted if isinstance(redaction_raw.redacted, dict) else {},
                redaction_hits=[
                    RedactionHitResponse(type=h.type, field=h.field, count=h.count)
                    for h in redaction_raw.hits
                ],
                approval=ApprovalSummaryResponse(
                    approval_id=consumed.approval_id,
                    approval_handle=None,
                    status="executed",
                    expires_at=consumed.expires_at_iso,
                    requires_confirmation_code=consumed.requires_confirmation_code,
                ),
                execution_result=safe_exec_result if isinstance(safe_exec_result, dict) else {"value": safe_exec_result},
                audit_seq=audit_entry.seq,
                audit_hash=audit_entry.event_hash,
                latency_ms=latency_ms,
            )

        # Stage 4: Policy evaluation
        evaluation = evaluate_policy(
            self.policy,
            tool,
            raw_args,
            peel_result,
            has_secrets,
            self.workspace_root,
        )

        # Stage 5: Cross-call taint & mutation velocity
        extra_rules: list[RuleMatchResult] = []
        if audience_violation is not None:
            extra_rules.append(audience_violation)

        taint_rules, taint_bonus = self.context.check_taint_rules(self.policy, meta.traceId, tool)
        extra_rules.extend(taint_rules)

        scope_key = meta.traceId or meta.clientId
        velocity_rules, velocity_bonus = self.context.check_velocity(
            self.policy,
            scope_key,
            tool,
            is_mutating=evaluation.is_mutating,
        )
        extra_rules.extend(velocity_rules)

        # Resolve final decision with strict deny > approve > allow
        all_rules = list(evaluation.matched_rules) + extra_rules
        final_decision = max((r.action for r in all_rules), key=lambda a: ACTION_PRECEDENCE[a])
        if final_decision in ("deny", "approve"):
            display_rules = sorted(
                (r for r in all_rules if r.action != "allow"),
                key=lambda r: (ACTION_PRECEDENCE[r.action], r.weight),
                reverse=True,
            )
        else:
            display_rules = all_rules

        # Stage 6: Explainable risk scoring on redacted text
        risk = score_risk(
            tool=tool,
            evaluation=evaluation,
            peel_result=peel_result,
            redaction_result=redaction_raw,
            client_id=meta.clientId,
            extra_rules=extra_rules,
            taint_bonus=taint_bonus,
            velocity_bonus=velocity_bonus,
        )

        # Record taint produced by read_file / sensitive reads / secret exposure
        exec_result: dict[str, Any] | None = None
        approval_summary: ApprovalSummaryResponse | None = None
        status: str

        if final_decision == "allow":
            raw_exec = self.executor.execute(tool, raw_args)
            safe_exec = redact_value(raw_exec).redacted
            exec_result = safe_exec if isinstance(safe_exec, dict) else {"value": safe_exec}
            status = "executed"
            self._allowed += 1
            self.context.detect_and_record_taint(
                meta.traceId,
                tool,
                raw_args,
                has_secrets,
                str(exec_result),
            )
        elif final_decision == "approve":
            # Also track sensitive/untrusted read taint if an agent attempts to read .env or untrusted files
            self.context.detect_and_record_taint(meta.traceId, tool, raw_args, has_secrets)
            reason = display_rules[0].reason if display_rules else "Action requires operator approval."
            pending = self.approvals.create_pending(
                request_id=request_id,
                tool=tool,
                client_id=meta.clientId,
                trace_id=meta.traceId,
                canonical_args_hash=canonical_hash,
                peeled_args_hash=peel_result.peeled_args_hash,
                policy_hash=self.policy.policy_hash,
                redacted_args=redaction_raw.redacted if isinstance(redaction_raw.redacted, dict) else {},
                peel_trace=[s.model_dump() for s in safe_peel_trace],
                highlights=[
                    {"field": h.field, "excerpt": h.excerpt, "start": h.start, "end": h.end, "label": h.label}
                    for h in risk.highlights
                ],
                risk_score=risk.risk_score,
                owasp_tags=risk.owasp_tags,
                reason=reason,
            )
            approval_summary = ApprovalSummaryResponse(
                approval_id=pending.approval_id,
                approval_handle=None,
                status="pending",
                expires_at=pending.expires_at_iso,
                requires_confirmation_code=pending.requires_confirmation_code,
                confirmation_hint=(
                    "Type the 4-character confirmation code shown to approve high-risk action"
                    if pending.requires_confirmation_code
                    else None
                ),
                confirmation_code=pending.confirmation_code,
            )
            status = "pending_approval"
            self._pending_approval += 1
        else:
            self.context.detect_and_record_taint(meta.traceId, tool, raw_args, has_secrets)
            status = "denied"
            self._denied += 1

        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        self._latencies_ms.append(latency_ms)
        self._total_requests += 1
        self._redaction_hits += redaction_raw.total_hits

        audit_entry = self.audit.append(
            event_type="intercept",
            decision=final_decision,
            risk_score=risk.risk_score,
            owasp_tags=risk.owasp_tags,
            request_id=request_id,
            tool=tool,
            client_id=meta.clientId,
            trace_id=meta.traceId,
            canonical_args_hash=canonical_hash,
            policy_hash=self.policy.policy_hash,
            redacted_payload={
                "status": status,
                "arguments": redaction_raw.redacted,
                "matched_rule_ids": [r.rule_id for r in display_rules],
                "peel_layers": [s.layer for s in safe_peel_trace],
            },
        )

        return InterceptResponse(
            request_id=request_id,
            decision=final_decision,
            status=status,
            risk_score=risk.risk_score,
            risk_level=risk.risk_level,
            owasp_tags=risk.owasp_tags,
            matched_rules=[
                MatchedRuleResponse(
                    rule_id=r.rule_id,
                    action=r.action,
                    weight=r.weight,
                    owasp_tags=r.owasp_tags,
                    reason=r.reason,
                )
                for r in display_rules
            ],
            highlights=[
                HighlightResponse(
                    field=h.field,
                    excerpt=h.excerpt,
                    start=h.start,
                    end=h.end,
                    label=h.label,
                )
                for h in risk.highlights
            ],
            peel_trace=safe_peel_trace,
            redacted_arguments=redaction_raw.redacted if isinstance(redaction_raw.redacted, dict) else {},
            redaction_hits=[
                RedactionHitResponse(type=h.type, field=h.field, count=h.count)
                for h in redaction_raw.hits
            ],
            approval=approval_summary,
            execution_result=exec_result,
            audit_seq=audit_entry.seq,
            audit_hash=audit_entry.event_hash,
            latency_ms=latency_ms,
        )

    def simulate(self, request: InterceptRequest) -> dict[str, Any]:
        """Dry-run a tool call without mutating approvals, taint, velocity, or audit tables."""
        start = time.perf_counter()
        meta = request.meta
        audience_violation = validate_protocol_and_audience(meta, self.policy.config.allowed_audiences)
        peel_result = peel_arguments(request.tool, request.arguments)
        redaction_raw = redact_value(request.arguments)
        redaction_peeled = redact_value(peel_result.peeled_arguments)
        has_secrets = redaction_raw.has_secrets or redaction_peeled.has_secrets

        evaluation = evaluate_policy(
            self.policy,
            request.tool,
            request.arguments,
            peel_result,
            has_secrets,
            self.workspace_root,
        )
        extra_rules = [audience_violation] if audience_violation is not None else []
        all_rules = list(evaluation.matched_rules) + extra_rules
        final_decision = max((r.action for r in all_rules), key=lambda a: ACTION_PRECEDENCE[a])
        display_rules = (
            sorted(
                (r for r in all_rules if r.action != "allow"),
                key=lambda r: (ACTION_PRECEDENCE[r.action], r.weight),
                reverse=True,
            )
            if final_decision in ("deny", "approve")
            else all_rules
        )
        risk = score_risk(
            tool=request.tool,
            evaluation=evaluation,
            peel_result=peel_result,
            redaction_result=redaction_raw,
            client_id=meta.clientId,
            extra_rules=extra_rules,
        )
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return {
            "simulated": True,
            "decision": final_decision,
            "risk_score": risk.risk_score,
            "risk_level": risk.risk_level,
            "owasp_tags": risk.owasp_tags,
            "matched_rules": [
                {
                    "rule_id": r.rule_id,
                    "action": r.action,
                    "weight": r.weight,
                    "owasp_tags": r.owasp_tags,
                    "reason": r.reason,
                }
                for r in display_rules
            ],
            "highlights": [
                {
                    "field": h.field,
                    "excerpt": h.excerpt,
                    "start": h.start,
                    "end": h.end,
                    "label": h.label,
                }
                for h in risk.highlights
            ],
            "peel_trace": [
                {
                    "field": s.field,
                    "layer": s.layer,
                    "preview": str(redact_value(s.preview).redacted),
                }
                for s in peel_result.peel_trace
            ],
            "redacted_arguments": redaction_raw.redacted,
            "redaction_hits": [
                {"type": h.type, "field": h.field, "count": h.count}
                for h in redaction_raw.hits
            ],
            "latency_ms": latency_ms,
        }

    def approve_request(
        self,
        approval_id: str,
        operator_note: str | None = None,
        confirmation_code: str | None = None,
    ) -> ApprovalRecord:
        record = self.approvals.approve(
            approval_id,
            operator_note=operator_note,
            confirmation_code=confirmation_code,
        )
        self.audit.append(
            event_type="approval_granted",
            decision="approve",
            risk_score=record.risk_score,
            owasp_tags=record.owasp_tags,
            request_id=record.request_id,
            tool=record.tool,
            client_id=record.client_id,
            trace_id=record.trace_id,
            canonical_args_hash=record.canonical_args_hash,
            policy_hash=record.policy_hash,
            redacted_payload={
                "approval_id": record.approval_id,
                "operator_note": operator_note,
            },
        )
        return record

    def deny_request(self, approval_id: str, operator_note: str | None = None) -> ApprovalRecord:
        record = self.approvals.deny(approval_id, operator_note=operator_note)
        self.audit.append(
            event_type="approval_denied",
            decision="deny",
            risk_score=record.risk_score,
            owasp_tags=record.owasp_tags,
            request_id=record.request_id,
            tool=record.tool,
            client_id=record.client_id,
            trace_id=record.trace_id,
            canonical_args_hash=record.canonical_args_hash,
            policy_hash=record.policy_hash,
            redacted_payload={
                "approval_id": record.approval_id,
                "operator_note": operator_note,
            },
        )
        return record

    def metrics(self) -> dict[str, Any]:
        audit_res = self.audit.verify_chain()
        samples = list(self._latencies_ms)
        return {
            "total_requests": self._total_requests,
            "allowed": self._allowed,
            "pending_approval": self._pending_approval,
            "denied": self._denied,
            "executed_via_approval": self._executed_via_approval,
            "redaction_hits": self._redaction_hits,
            "audit_valid": audit_res.valid,
            "audit_count": audit_res.checked_count,
            "p50_latency_ms": _percentile(samples, 50.0),
            "p95_latency_ms": _percentile(samples, 95.0),
            "last_scorecard": self.last_scorecard,
        }
