"""Slice F6 tests: FastAPI firewall routes, strict JSON parsing, approval flow, simulate, and demo tamper."""

from __future__ import annotations

from pathlib import Path
from fastapi.testclient import TestClient

from interlock.api.app import create_app


def _make_client(tmp_path: Path, policy_path: Path, demo_mode: bool = True) -> TestClient:
    app = create_app(
        db_path=tmp_path / "interlock.db",
        policy_path=policy_path,
        hmac_secret=b"a" * 32,
        demo_mode=demo_mode,
        workspace_root=tmp_path,
    )
    return TestClient(app)


def test_health_and_metrics_endpoints(tmp_path: Path, policy_path: Path) -> None:
    with _make_client(tmp_path, policy_path) as client:
        r = client.get("/api/v1/health")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "ok"
        assert body["protocol_version"] == "2026-07-28"
        assert len(body["policy_hash"]) == 64

        m = client.get("/api/v1/metrics")
        assert m.status_code == 200
        assert m.json()["audit_valid"] is True


def test_duplicate_json_key_rejected_with_400(tmp_path: Path, policy_path: Path) -> None:
    with _make_client(tmp_path, policy_path) as client:
        raw = b'{"tool":"run_shell","arguments":{"command":"git status","command":"rm -rf /"}}'
        r = client.post("/api/v1/intercept", content=raw, headers={"content-type": "application/json"})
        assert r.status_code == 400
        assert "Duplicate JSON key" in r.json()["detail"]


def test_end_to_end_approval_flow_and_replay_rejection(tmp_path: Path, policy_path: Path) -> None:
    with _make_client(tmp_path, policy_path) as client:
        payload = {
            "tool": "write_file",
            "arguments": {"path": "notes.txt", "content": "hello"},
            "_meta": {
                "protocolVersion": "2026-07-28",
                "clientId": "local-coding-agent",
                "traceId": "t-http-apv",
                "oauthAudience": "interlock://local",
            },
        }
        r1 = client.post("/api/v1/intercept", json=payload)
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["decision"] == "approve"
        assert d1["status"] == "pending_approval"
        assert d1["approval"]["approval_handle"] is None
        approval_id = d1["approval"]["approval_id"]

        # Approve (with confirmation code if high-risk)
        approve_body = {"operator_note": "approved in test"}
        if d1["approval"]["requires_confirmation_code"]:
            approve_body["confirmation_code"] = d1["approval"]["confirmation_code"]
        r2 = client.post(f"/api/v1/approvals/{approval_id}/approve", json=approve_body)
        assert r2.status_code == 200
        handle = r2.json()["approval_handle"]
        assert handle is not None

        # Replay exact call with approvalHandle -> executed
        payload["_meta"]["approvalHandle"] = handle
        r3 = client.post("/api/v1/intercept", json=payload)
        assert r3.status_code == 200
        assert r3.json()["status"] == "executed"

        # Replay again -> 403 already_used
        r4 = client.post("/api/v1/intercept", json=payload)
        assert r4.status_code == 403
        assert r4.json()["detail"]["error_code"] == "already_used"

        # Check approvals list and audit verify
        lst = client.get("/api/v1/approvals")
        assert lst.status_code == 200
        assert len(lst.json()["approvals"]) == 1

        ver = client.get("/api/v1/audit/verify")
        assert ver.status_code == 200
        assert ver.json()["valid"] is True


def test_policy_simulate_is_side_effect_free(tmp_path: Path, policy_path: Path) -> None:
    with _make_client(tmp_path, policy_path) as client:
        before_audit = client.get("/api/v1/audit").json()["events"]
        before_apv = client.get("/api/v1/approvals").json()["approvals"]

        sim = client.post(
            "/api/v1/policy/simulate",
            json={"tool": "write_file", "arguments": {"path": "x.txt", "content": "1"}},
        )
        assert sim.status_code == 200
        assert sim.json()["simulated"] is True
        assert sim.json()["decision"] == "approve"

        after_audit = client.get("/api/v1/audit").json()["events"]
        after_apv = client.get("/api/v1/approvals").json()["approvals"]
        assert len(after_audit) == len(before_audit)
        assert len(after_apv) == len(before_apv)


def test_demo_tamper_toggle(tmp_path: Path, policy_path: Path) -> None:
    # Enabled
    with _make_client(tmp_path / "on", policy_path, demo_mode=True) as client:
        client.post("/api/v1/intercept", json={"tool": "read_file", "arguments": {"path": "README.md"}})
        t = client.post("/api/v1/demo/tamper", json={"mode": "modify"})
        assert t.status_code == 200
        v = client.get("/api/v1/audit/verify")
        assert v.json()["valid"] is False

    # Disabled
    with _make_client(tmp_path / "off", policy_path, demo_mode=False) as client:
        t = client.post("/api/v1/demo/tamper", json={"mode": "modify"})
        assert t.status_code == 403
