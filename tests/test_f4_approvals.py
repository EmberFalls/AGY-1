"""Slice F4 tests: single-use HMAC approval gate, binding checks, and concurrency double-spend."""

from __future__ import annotations

import threading
from pathlib import Path
import pytest

from interlock.core.approvals import ApprovalError, ApprovalStore
from interlock.core.canonicalize import canonicalize_json


def _make_pending(
    store: ApprovalStore,
    *,
    tool: str = "write_file",
    client_id: str = "local-coding-agent",
    args: dict | None = None,
    policy_hash: str = "p" * 64,
    risk_score: int = 40,
):
    payload = args if args is not None else {"path": "src/app.py", "content": "print(1)"}
    _, digest = canonicalize_json(payload)
    return (
        store.create_pending(
            request_id="req_test123",
            tool=tool,
            client_id=client_id,
            trace_id="trace-apv",
            canonical_args_hash=digest,
            peeled_args_hash=digest,
            policy_hash=policy_hash,
            redacted_args=payload,
            peel_trace=[],
            highlights=[],
            risk_score=risk_score,
            owasp_tags=["ASI09"],
            reason="Requires operator approval.",
        ),
        digest,
    )


def test_lifecycle_approve_consume_once_and_deny(tmp_path: Path, fake_clock) -> None:
    store = ApprovalStore(tmp_path / "interlock.db", hmac_secret=b"k" * 32, clock=fake_clock)
    pending, digest = _make_pending(store)
    assert pending.status == "pending"
    assert pending.approval_handle is None

    approved = store.approve(pending.approval_id, operator_note="looks safe")
    assert approved.status == "approved"
    assert approved.approval_handle is not None

    consumed = store.verify_and_consume(
        handle=approved.approval_handle,
        tool="write_file",
        client_id="local-coding-agent",
        canonical_args_hash=digest,
        peeled_args_hash=digest,
        policy_hash="p" * 64,
    )
    assert consumed.status == "executed"

    with pytest.raises(ApprovalError) as exc_info:
        store.verify_and_consume(
            handle=approved.approval_handle,
            tool="write_file",
            client_id="local-coding-agent",
            canonical_args_hash=digest,
            peeled_args_hash=digest,
            policy_hash="p" * 64,
        )
    assert exc_info.value.code == "already_used"

    pending2, _ = _make_pending(store)
    denied = store.deny(pending2.approval_id, operator_note="no")
    assert denied.status == "denied"


def test_high_risk_requires_exact_confirmation_code(tmp_path: Path, fake_clock) -> None:
    store = ApprovalStore(tmp_path / "interlock.db", hmac_secret=b"k" * 32, clock=fake_clock)
    pending, _ = _make_pending(store, risk_score=85)
    assert pending.requires_confirmation_code is True
    assert pending.confirmation_code is not None
    assert len(pending.confirmation_code) == 4

    with pytest.raises(ApprovalError) as exc_missing:
        store.approve(pending.approval_id)
    assert exc_missing.value.code == "confirmation_code_required"

    with pytest.raises(ApprovalError) as exc_wrong:
        store.approve(pending.approval_id, confirmation_code="ZZZZ" if pending.confirmation_code != "ZZZZ" else "AAAA")
    assert exc_wrong.value.code == "confirmation_code_required"

    approved = store.approve(pending.approval_id, confirmation_code=pending.confirmation_code)
    assert approved.status == "approved"
    assert approved.approval_handle is not None


@pytest.mark.parametrize(
    ("mutation_kind", "expected_code"),
    [
        ("argument_mismatch", "argument_mismatch"),
        ("tool_mismatch", "tool_mismatch"),
        ("client_mismatch", "client_mismatch"),
        ("policy_drift", "policy_drift"),
        ("forged_hmac", "invalid_signature"),
        ("expired", "expired"),
    ],
    ids=[
        "arg_mutated",
        "tool_swap",
        "client_swap",
        "policy_drift",
        "forged_hmac",
        "expired_ttl",
    ],
)
def test_binding_and_signature_rejections(
    tmp_path: Path,
    fake_clock,
    mutation_kind: str,
    expected_code: str,
) -> None:
    store = ApprovalStore(tmp_path / "interlock.db", hmac_secret=b"s" * 32, clock=fake_clock, default_ttl_seconds=60)
    pending, digest = _make_pending(store)
    approved = store.approve(pending.approval_id)
    assert approved.approval_handle is not None

    handle = approved.approval_handle
    tool = "write_file"
    client_id = "local-coding-agent"
    c_hash = digest
    p_hash = digest
    pol_hash = "p" * 64

    if mutation_kind == "argument_mismatch":
        _, c_hash = canonicalize_json({"path": "src/app.py", "content": "print(2)"})
    elif mutation_kind == "tool_mismatch":
        tool = "run_shell"
    elif mutation_kind == "client_mismatch":
        client_id = "other-agent"
    elif mutation_kind == "policy_drift":
        pol_hash = "q" * 64
    elif mutation_kind == "forged_hmac":
        apv_id, sig = handle.split(".", 1)
        handle = f"{apv_id}.{'0' * len(sig)}"
    elif mutation_kind == "expired":
        fake_clock.advance(61)

    with pytest.raises(ApprovalError) as exc_info:
        store.verify_and_consume(
            handle=handle,
            tool=tool,
            client_id=client_id,
            canonical_args_hash=c_hash,
            peeled_args_hash=p_hash,
            policy_hash=pol_hash,
        )
    assert exc_info.value.code == expected_code


def test_concurrent_double_spend_allows_exactly_one(tmp_path: Path, fake_clock) -> None:
    store = ApprovalStore(tmp_path / "interlock.db", hmac_secret=b"c" * 32, clock=fake_clock)
    pending, digest = _make_pending(store)
    approved = store.approve(pending.approval_id)
    assert approved.approval_handle is not None

    barrier = threading.Barrier(2)
    results: list[str] = []
    lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        try:
            store.verify_and_consume(
                handle=approved.approval_handle or "",
                tool="write_file",
                client_id="local-coding-agent",
                canonical_args_hash=digest,
                peeled_args_hash=digest,
                policy_hash="p" * 64,
            )
            outcome = "executed"
        except ApprovalError as exc:
            outcome = exc.code
        with lock:
            results.append(outcome)

    t1 = threading.Thread(target=worker)
    t2 = threading.Thread(target=worker)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert sorted(results) == ["already_used", "executed"]
