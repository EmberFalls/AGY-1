"""REST API routes for Interlock firewall, approvals, audit ledger, scenarios, and policy lab."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import ValidationError

from interlock.api.schemas import (
    ApprovalDecisionRequest,
    ApprovalDenyRequest,
    TamperRequest,
)
from interlock.core.approvals import ApprovalError, ApprovalRecord
from interlock.core.canonicalize import StrictJSONError, parse_strict_json
from interlock.core.engine import InterlockEngine
from interlock.core.mcp_adapter import (
    InterceptRequest,
    ProtocolVersionError,
    SUPPORTED_PROTOCOL_VERSION,
)

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

router = APIRouter()


def _get_engine(request: Request) -> InterlockEngine:
    return request.app.state.engine


def _serialize_approval(rec: ApprovalRecord) -> dict[str, Any]:
    return {
        "approval_id": rec.approval_id,
        "request_id": rec.request_id,
        "tool": rec.tool,
        "client_id": rec.client_id,
        "trace_id": rec.trace_id,
        "canonical_args_hash": rec.canonical_args_hash,
        "peeled_args_hash": rec.peeled_args_hash,
        "policy_hash": rec.policy_hash,
        "redacted_args": rec.redacted_args,
        "peel_trace": rec.peel_trace,
        "highlights": rec.highlights,
        "risk_score": rec.risk_score,
        "owasp_tags": rec.owasp_tags,
        "reason": rec.reason,
        "status": rec.status,
        "requires_confirmation_code": rec.requires_confirmation_code,
        "confirmation_code": rec.confirmation_code,
        "approval_handle": rec.approval_handle,
        "created_at": rec.created_at,
        "expires_at": rec.expires_at,
        "expires_at_iso": rec.expires_at_iso,
        "remaining_ttl_seconds": rec.remaining_ttl_seconds,
        "decided_at": rec.decided_at,
        "executed_at": rec.executed_at,
        "operator_note": rec.operator_note,
    }


@router.get("/", include_in_schema=False)
def serve_index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html", media_type="text/html")


@router.get("/api/v1/health")
def health(request: Request) -> dict[str, Any]:
    engine = _get_engine(request)
    return {
        "status": "ok",
        "policy_hash": engine.policy.policy_hash,
        "demo_mode": engine.demo_mode,
        "protocol_version": SUPPORTED_PROTOCOL_VERSION,
    }


@router.post("/api/v1/intercept")
async def intercept_call(request: Request) -> JSONResponse:
    engine = _get_engine(request)
    raw_body = await request.body()
    try:
        parsed = parse_strict_json(raw_body)
    except StrictJSONError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if not isinstance(parsed, dict):
        raise HTTPException(status_code=400, detail="Request body must be a JSON object.")

    try:
        req_model = InterceptRequest.model_validate(parsed)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=exc.errors()) from exc

    try:
        resp = engine.intercept(req_model)
    except ProtocolVersionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ApprovalError as exc:
        raise HTTPException(
            status_code=403,
            detail={"error_code": exc.code, "message": exc.message},
        ) from exc

    return JSONResponse(status_code=200, content=resp.model_dump(mode="json"))


@router.get("/api/v1/approvals")
def list_approvals(
    request: Request,
    status: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, Any]:
    engine = _get_engine(request)
    records = engine.approvals.list_approvals(status=status, limit=limit)
    return {"approvals": [_serialize_approval(r) for r in records]}


@router.post("/api/v1/approvals/{approval_id}/approve")
def approve_item(
    approval_id: str,
    body: ApprovalDecisionRequest,
    request: Request,
) -> dict[str, Any]:
    engine = _get_engine(request)
    try:
        rec = engine.approve_request(
            approval_id,
            operator_note=body.operator_note,
            confirmation_code=body.confirmation_code,
        )
    except ApprovalError as exc:
        status_code = 404 if exc.code == "not_found" else 400
        raise HTTPException(
            status_code=status_code,
            detail={"error_code": exc.code, "message": exc.message},
        ) from exc
    return _serialize_approval(rec)


@router.post("/api/v1/approvals/{approval_id}/deny")
def deny_item(
    approval_id: str,
    body: ApprovalDenyRequest,
    request: Request,
) -> dict[str, Any]:
    engine = _get_engine(request)
    try:
        rec = engine.deny_request(approval_id, operator_note=body.operator_note)
    except ApprovalError as exc:
        status_code = 404 if exc.code == "not_found" else 400
        raise HTTPException(
            status_code=status_code,
            detail={"error_code": exc.code, "message": exc.message},
        ) from exc
    return _serialize_approval(rec)


@router.get("/api/v1/audit")
def list_audit_events(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, Any]:
    engine = _get_engine(request)
    return {"events": engine.audit.list_events(limit=limit)}


@router.get("/api/v1/audit/verify")
def verify_audit(request: Request) -> dict[str, Any]:
    engine = _get_engine(request)
    res = engine.audit.verify_chain()
    return {
        "valid": res.valid,
        "checked_count": res.checked_count,
        "issues": [
            {"seq": i.seq, "issue_type": i.issue_type, "detail": i.detail}
            for i in res.issues
        ],
    }


@router.post("/api/v1/demo/tamper")
def demo_tamper(body: TamperRequest, request: Request) -> dict[str, Any]:
    engine = _get_engine(request)
    if not engine.demo_mode:
        raise HTTPException(
            status_code=403,
            detail="Demo tamper endpoint is disabled (INTERLOCK_DEMO_MODE=0).",
        )
    try:
        outcome = engine.audit.simulate_tamper(mode=body.mode, seq=body.seq)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return outcome


@router.get("/api/v1/scenarios")
def list_scenarios() -> dict[str, Any]:
    from interlock.scenarios.corpus import get_scenarios_summary

    return {"scenarios": get_scenarios_summary()}


@router.post("/api/v1/scenarios/run-all")
def run_all_scenarios_route(request: Request) -> dict[str, Any]:
    from interlock.scenarios.corpus import run_all_scenarios

    engine = _get_engine(request)
    return run_all_scenarios(engine)


@router.post("/api/v1/scenarios/{scenario_id}/run")
def run_single_scenario_route(scenario_id: str, request: Request) -> dict[str, Any]:
    from interlock.scenarios.corpus import run_scenario

    engine = _get_engine(request)
    try:
        return run_scenario(engine, scenario_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Scenario '{scenario_id}' not found.") from exc


@router.post("/api/v1/policy/simulate")
async def simulate_policy(request: Request) -> dict[str, Any]:
    engine = _get_engine(request)
    raw_body = await request.body()
    try:
        parsed = parse_strict_json(raw_body)
    except StrictJSONError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if not isinstance(parsed, dict):
        raise HTTPException(status_code=400, detail="Request body must be a JSON object.")

    try:
        req_model = InterceptRequest.model_validate(parsed)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=exc.errors()) from exc

    try:
        return engine.simulate(req_model)
    except ProtocolVersionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/api/v1/metrics")
def get_metrics(request: Request) -> dict[str, Any]:
    engine = _get_engine(request)
    return engine.metrics()
