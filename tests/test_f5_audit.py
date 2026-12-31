"""Slice F5 tests: hash-chained audit ledger, all 4 tamper modes, and CLI smoke tests."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from interlock.core.audit import AuditLedger, GENESIS_HASH
from interlock.core.context import open_sqlite


def _seed_ledger(db_path: Path, fake_clock) -> AuditLedger:
    ledger = AuditLedger(db_path, clock=fake_clock)
    for i in range(4):
        res = ledger.append(
            event_type="intercept",
            decision="deny" if i % 2 else "allow",
            risk_score=80 if i % 2 else 5,
            owasp_tags=["ASI05"] if i % 2 else [],
            request_id=f"req_{i}",
            tool="run_shell",
            client_id="local-coding-agent",
            redacted_payload={"step": i},
        )
        if i == 0:
            assert res.prev_hash == GENESIS_HASH
        assert res.seq == i + 1
        fake_clock.advance(1)
    return ledger


def test_audit_chain_valid_and_detects_modify(tmp_path: Path, fake_clock) -> None:
    db = tmp_path / "interlock.db"
    ledger = _seed_ledger(db, fake_clock)
    ok = ledger.verify_chain()
    assert ok.valid is True
    assert ok.checked_count == 4
    assert ok.issues == []

    # Direct SQL UPDATE on row 2
    with open_sqlite(db) as conn:
        conn.execute("UPDATE audit_events SET decision = 'allow', risk_score = 0 WHERE seq = 2")

    res = ledger.verify_chain()
    assert res.valid is False
    assert any(i.seq == 2 and i.issue_type == "hash_mismatch" for i in res.issues)


def test_audit_detects_delete_middle_row(tmp_path: Path, fake_clock) -> None:
    db = tmp_path / "interlock.db"
    ledger = _seed_ledger(db, fake_clock)

    with open_sqlite(db) as conn:
        conn.execute("DELETE FROM audit_events WHERE seq = 2")

    res = ledger.verify_chain()
    assert res.valid is False
    issue_types = {i.issue_type for i in res.issues}
    assert "seq_gap" in issue_types
    assert "prev_hash_mismatch" in issue_types


def test_audit_detects_payload_swap(tmp_path: Path, fake_clock) -> None:
    db = tmp_path / "interlock.db"
    ledger = _seed_ledger(db, fake_clock)

    with open_sqlite(db) as conn:
        p1 = conn.execute("SELECT redacted_payload_json FROM audit_events WHERE seq = 1").fetchone()[0]
        p2 = conn.execute("SELECT redacted_payload_json FROM audit_events WHERE seq = 2").fetchone()[0]
        conn.execute("UPDATE audit_events SET redacted_payload_json = ? WHERE seq = 1", (p2,))
        conn.execute("UPDATE audit_events SET redacted_payload_json = ? WHERE seq = 2", (p1,))

    res = ledger.verify_chain()
    assert res.valid is False
    assert any(i.seq == 1 and i.issue_type == "hash_mismatch" for i in res.issues)
    assert any(i.seq == 2 and i.issue_type == "hash_mismatch" for i in res.issues)


def test_audit_detects_tail_truncation_via_checkpoint(tmp_path: Path, fake_clock) -> None:
    db = tmp_path / "interlock.db"
    ledger = _seed_ledger(db, fake_clock)

    with open_sqlite(db) as conn:
        conn.execute("DELETE FROM audit_events WHERE seq = 4")

    res = ledger.verify_chain()
    assert res.valid is False
    assert any(i.seq == 4 and i.issue_type == "tail_truncation" for i in res.issues)


def test_cli_verify_and_simulate_tamper(tmp_path: Path, fake_clock) -> None:
    db = tmp_path / "cli_audit.db"
    _seed_ledger(db, fake_clock)

    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent / "src")

    ok = subprocess.run(
        [sys.executable, "-m", "interlock", "verify-audit", "--db", str(db)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert ok.returncode == 0
    assert '"valid": true' in ok.stdout

    tamper = subprocess.run(
        [sys.executable, "-m", "interlock", "simulate-tamper", "--db", str(db), "--mode", "modify"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert tamper.returncode == 0

    bad = subprocess.run(
        [sys.executable, "-m", "interlock", "verify-audit", "--db", str(db)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert bad.returncode == 1
    assert '"valid": false' in bad.stdout
