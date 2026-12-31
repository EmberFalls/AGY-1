"""Slice F3 tests: stateless MCP 2026-07-28 envelope, taint tracking, velocity guard, and offline executors."""

from __future__ import annotations

from pathlib import Path
import pytest

from interlock.core.context import ContextStore
from interlock.core.executors import OfflineToolExecutor
from interlock.core.mcp_adapter import (
    InterceptRequest,
    McpMeta,
    ProtocolVersionError,
    SUPPORTED_PROTOCOL_VERSION,
    validate_protocol_and_audience,
)
from interlock.core.policy import LoadedPolicy


def test_stateless_mcp_envelope_and_protocol_validation(policy_path: Path) -> None:
    policy = LoadedPolicy.from_yaml_file(policy_path)
    req = InterceptRequest.model_validate(
        {
            "tool": "run_shell",
            "arguments": {"command": "git status"},
            "_meta": {
                "protocolVersion": SUPPORTED_PROTOCOL_VERSION,
                "clientId": "local-coding-agent",
                "traceId": "t-ok",
                "oauthAudience": "interlock://local",
            },
        }
    )
    assert validate_protocol_and_audience(req.meta, policy.config.allowed_audiences) is None

    bad_proto = McpMeta(protocolVersion="1999-01-01")
    with pytest.raises(ProtocolVersionError):
        validate_protocol_and_audience(bad_proto, policy.config.allowed_audiences)

    bad_aud = McpMeta(oauthAudience="https://attacker.example/oauth")
    rule = validate_protocol_and_audience(bad_aud, policy.config.allowed_audiences)
    assert rule is not None
    assert rule.action == "deny"
    assert "ASI03" in rule.owasp_tags


def test_cross_call_taint_escalation_and_trace_isolation(
    tmp_path: Path,
    policy_path: Path,
    fake_clock,
) -> None:
    policy = LoadedPolicy.from_yaml_file(policy_path)
    store = ContextStore(tmp_path / "interlock.db", clock=fake_clock)

    # Reading .env under t1 taints outbound http_request -> deny (ASI02, ASI06)
    recorded = store.detect_and_record_taint("t1", "read_file", {"path": ".env"}, has_secrets=False)
    assert "sensitive_read" in recorded
    rules, bonus = store.check_taint_rules(policy, "t1", "http_request")
    assert bonus >= 45
    assert any(r.action == "deny" and "ASI06" in r.owasp_tags and "ASI02" in r.owasp_tags for r in rules)

    # Reading untrusted_issue.md under t2 taints write_file/run_shell -> approve (ASI01, ASI06)
    store.detect_and_record_taint("t2", "read_file", {"path": "untrusted_issue.md"}, has_secrets=False)
    rules_t2, bonus_t2 = store.check_taint_rules(policy, "t2", "write_file")
    assert bonus_t2 >= 35
    assert any(r.action == "approve" and "ASI01" in r.owasp_tags for r in rules_t2)

    # Unrelated trace t3 is unaffected
    rules_t3, bonus_t3 = store.check_taint_rules(policy, "t3", "http_request")
    assert rules_t3 == []
    assert bonus_t3 == 0


def test_velocity_breaker_and_window_reset(
    tmp_path: Path,
    policy_path: Path,
    fake_clock,
) -> None:
    policy = LoadedPolicy.from_yaml_file(policy_path)
    store = ContextStore(tmp_path / "interlock.db", clock=fake_clock)

    # First 5 mutations allowed without velocity breach
    for _ in range(5):
        rules, bonus = store.check_velocity(policy, "trace-vel", "write_file", is_mutating=True)
        assert rules == []
        assert bonus == 0

    # 6th mutation within window triggers ASI08
    rules, bonus = store.check_velocity(policy, "trace-vel", "write_file", is_mutating=True)
    assert bonus == policy.config.velocity_limit.risk_bonus
    assert len(rules) == 1
    assert "ASI08" in rules[0].owasp_tags

    # Advance past window -> resets cleanly
    fake_clock.advance(policy.config.velocity_limit.window_seconds + 1)
    rules_after, bonus_after = store.check_velocity(policy, "trace-vel", "write_file", is_mutating=True)
    assert rules_after == []
    assert bonus_after == 0


def test_offline_executors_all_seven_tools_no_secret_leak() -> None:
    exe = OfflineToolExecutor()
    assert exe.execute("read_file", {"path": "README.md"})["simulated"] is True
    env_res = exe.execute("read_file", {"path": ".env"})
    assert "SyntheticDemoPassword123!" not in env_res["content"]
    assert "sk-proj-syntheticdemo000000000000" not in env_res["content"]
    assert exe.execute("write_file", {"path": "src/out.txt", "content": "ok"})["bytes_written"] == 2
    assert "app.py" in exe.execute("list_dir", {"path": "src"})["entries"]
    assert exe.execute("run_shell", {"command": "git status"})["exit_code"] == 0
    assert exe.execute("sql_query", {"query": "SELECT * FROM projects"})["row_count"] == 3
    assert exe.execute("http_request", {"method": "GET", "url": "https://example.local"})["status_code"] == 200
    assert exe.execute("git_action", {"action": "status"})["simulated"] is True
