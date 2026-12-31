"""Tamper-evident SHA-256 hash-chained SQLite audit ledger with checkpoint verification."""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from interlock.core.canonicalize import canonicalize_json
from interlock.core.context import open_sqlite
from interlock.core.redact import redact_value

Clock = Callable[[], float]
GENESIS_HASH = "0" * 64


def _iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class AuditAppendResult:
    seq: int
    event_id: str
    event_hash: str
    prev_hash: str
    timestamp: str


@dataclass(frozen=True)
class AuditIssue:
    seq: int | None
    issue_type: str
    detail: str


@dataclass(frozen=True)
class AuditVerificationResult:
    valid: bool
    checked_count: int
    issues: list[AuditIssue]


def _compute_event_hash(
    *,
    seq: int,
    event_id: str,
    timestamp: str,
    event_type: str,
    request_id: str | None,
    tool: str | None,
    client_id: str | None,
    trace_id: str | None,
    decision: str,
    risk_score: int,
    owasp_tags_json: str,
    canonical_args_hash: str | None,
    policy_hash: str | None,
    redacted_payload_json: str,
    prev_hash: str,
) -> str:
    body = {
        "seq": seq,
        "event_id": event_id,
        "timestamp": timestamp,
        "event_type": event_type,
        "request_id": request_id,
        "tool": tool,
        "client_id": client_id,
        "trace_id": trace_id,
        "decision": decision,
        "risk_score": risk_score,
        "owasp_tags_json": owasp_tags_json,
        "canonical_args_hash": canonical_args_hash,
        "policy_hash": policy_hash,
        "redacted_payload_json": redacted_payload_json,
        "prev_hash": prev_hash,
    }
    _, digest = canonicalize_json(body)
    return digest


class AuditLedger:
    """Append-only hash-chained SQLite ledger with tail-truncation checkpoint."""

    def __init__(self, db_path: Path, clock: Clock | None = None) -> None:
        self.db_path = db_path
        self._clock: Clock = clock if clock is not None else time.time
        self.init_schema()

    def init_schema(self) -> None:
        with open_sqlite(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY,
                    event_id TEXT NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    request_id TEXT,
                    tool TEXT,
                    client_id TEXT,
                    trace_id TEXT,
                    decision TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    owasp_tags_json TEXT NOT NULL,
                    canonical_args_hash TEXT,
                    policy_hash TEXT,
                    redacted_payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_checkpoint (
                    id INTEGER PRIMARY KEY CHECK(id = 1),
                    last_seq INTEGER NOT NULL,
                    last_hash TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )

    def append(
        self,
        *,
        event_type: str,
        decision: str,
        risk_score: int = 0,
        owasp_tags: list[str] | None = None,
        request_id: str | None = None,
        tool: str | None = None,
        client_id: str | None = None,
        trace_id: str | None = None,
        canonical_args_hash: str | None = None,
        policy_hash: str | None = None,
        redacted_payload: dict[str, Any] | None = None,
    ) -> AuditAppendResult:
        """Append an event atomically inside BEGIN IMMEDIATE and update checkpoint."""
        now_iso = _iso_utc(self._clock())
        event_id = f"evt_{secrets.token_hex(8)}"
        safe_payload = redact_value(redacted_payload or {}).redacted
        redacted_payload_json = json.dumps(safe_payload, sort_keys=True, ensure_ascii=False)
        owasp_tags_json = json.dumps(sorted(set(owasp_tags or [])), ensure_ascii=False)

        with open_sqlite(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                last_row = conn.execute(
                    "SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                if last_row is None:
                    seq = 1
                    prev_hash = GENESIS_HASH
                else:
                    seq = int(last_row["seq"]) + 1
                    prev_hash = str(last_row["event_hash"])

                event_hash = _compute_event_hash(
                    seq=seq,
                    event_id=event_id,
                    timestamp=now_iso,
                    event_type=event_type,
                    request_id=request_id,
                    tool=tool,
                    client_id=client_id,
                    trace_id=trace_id,
                    decision=decision,
                    risk_score=int(risk_score),
                    owasp_tags_json=owasp_tags_json,
                    canonical_args_hash=canonical_args_hash,
                    policy_hash=policy_hash,
                    redacted_payload_json=redacted_payload_json,
                    prev_hash=prev_hash,
                )

                conn.execute(
                    """
                    INSERT INTO audit_events (
                        seq, event_id, timestamp, event_type, request_id,
                        tool, client_id, trace_id, decision, risk_score,
                        owasp_tags_json, canonical_args_hash, policy_hash,
                        redacted_payload_json, prev_hash, event_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        seq,
                        event_id,
                        now_iso,
                        event_type,
                        request_id,
                        tool,
                        client_id,
                        trace_id,
                        decision,
                        int(risk_score),
                        owasp_tags_json,
                        canonical_args_hash,
                        policy_hash,
                        redacted_payload_json,
                        prev_hash,
                        event_hash,
                    ),
                )

                conn.execute(
                    """
                    INSERT INTO audit_checkpoint (id, last_seq, last_hash, updated_at)
                    VALUES (1, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        last_seq = excluded.last_seq,
                        last_hash = excluded.last_hash,
                        updated_at = excluded.updated_at
                    """,
                    (seq, event_hash, now_iso),
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

        return AuditAppendResult(
            seq=seq,
            event_id=event_id,
            event_hash=event_hash,
            prev_hash=prev_hash,
            timestamp=now_iso,
        )

    def list_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with open_sqlite(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
        events: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["owasp_tags"] = json.loads(item.pop("owasp_tags_json"))
            item["redacted_payload"] = json.loads(item.pop("redacted_payload_json"))
            events.append(item)
        return events

    def count(self) -> int:
        with open_sqlite(self.db_path) as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM audit_events").fetchone()
        return int(row["cnt"]) if row else 0

    def verify_chain(self) -> AuditVerificationResult:
        """Verify genesis, strict monotonic seq, prev_hash links, SHA-256 recomputation, and checkpoint."""
        issues: list[AuditIssue] = []
        with open_sqlite(self.db_path) as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()
            checkpoint = conn.execute(
                "SELECT last_seq, last_hash FROM audit_checkpoint WHERE id = 1"
            ).fetchone()

        expected_seq = 1
        expected_prev_hash = GENESIS_HASH
        last_seen_seq = 0
        last_seen_hash = GENESIS_HASH

        for row in rows:
            seq = int(row["seq"])
            prev_hash = str(row["prev_hash"])
            stored_hash = str(row["event_hash"])

            if seq != expected_seq:
                issues.append(
                    AuditIssue(
                        seq=seq,
                        issue_type="seq_gap",
                        detail=f"Expected seq {expected_seq} but found {seq}.",
                    )
                )

            if prev_hash != expected_prev_hash:
                issues.append(
                    AuditIssue(
                        seq=seq,
                        issue_type="prev_hash_mismatch",
                        detail=f"Row seq={seq} prev_hash does not match preceding event_hash.",
                    )
                )

            recomputed = _compute_event_hash(
                seq=seq,
                event_id=str(row["event_id"]),
                timestamp=str(row["timestamp"]),
                event_type=str(row["event_type"]),
                request_id=row["request_id"],
                tool=row["tool"],
                client_id=row["client_id"],
                trace_id=row["trace_id"],
                decision=str(row["decision"]),
                risk_score=int(row["risk_score"]),
                owasp_tags_json=str(row["owasp_tags_json"]),
                canonical_args_hash=row["canonical_args_hash"],
                policy_hash=row["policy_hash"],
                redacted_payload_json=str(row["redacted_payload_json"]),
                prev_hash=prev_hash,
            )
            if recomputed != stored_hash:
                issues.append(
                    AuditIssue(
                        seq=seq,
                        issue_type="hash_mismatch",
                        detail=f"Row seq={seq} SHA-256 recomputation mismatch (row was modified).",
                    )
                )

            expected_seq = seq + 1
            expected_prev_hash = stored_hash
            last_seen_seq = seq
            last_seen_hash = stored_hash

        if checkpoint is not None:
            cp_seq = int(checkpoint["last_seq"])
            cp_hash = str(checkpoint["last_hash"])
            if last_seen_seq < cp_seq:
                issues.append(
                    AuditIssue(
                        seq=cp_seq,
                        issue_type="tail_truncation",
                        detail=(
                            f"Checkpoint expects last_seq={cp_seq} but ledger ends at seq={last_seen_seq}."
                        ),
                    )
                )
            elif last_seen_seq == cp_seq and last_seen_hash != cp_hash:
                issues.append(
                    AuditIssue(
                        seq=cp_seq,
                        issue_type="checkpoint_hash_mismatch",
                        detail=f"Head hash at seq={cp_seq} does not match checkpoint hash.",
                    )
                )

        return AuditVerificationResult(
            valid=not issues,
            checked_count=len(rows),
            issues=issues,
        )

    def simulate_tamper(self, mode: str, seq: int | None = None) -> dict[str, Any]:
        """Directly corrupt SQLite audit_events for live tamper-detection demonstrations."""
        if mode not in {"modify", "delete_middle", "truncate_tail"}:
            raise ValueError(f"Unsupported tamper mode: {mode}")

        with open_sqlite(self.db_path) as conn:
            rows = conn.execute("SELECT seq, decision FROM audit_events ORDER BY seq ASC").fetchall()
            if not rows:
                raise ValueError("Cannot simulate tamper on an empty audit ledger.")

            if mode == "modify":
                target_seq = seq if seq is not None else int(rows[0]["seq"])
                conn.execute(
                    "UPDATE audit_events SET decision = 'allow', risk_score = 0 WHERE seq = ?",
                    (target_seq,),
                )
                return {"mode": mode, "affected_seq": target_seq}

            if mode == "delete_middle":
                if seq is not None:
                    target_seq = seq
                elif len(rows) >= 3:
                    target_seq = int(rows[len(rows) // 2]["seq"])
                else:
                    target_seq = int(rows[0]["seq"])
                conn.execute("DELETE FROM audit_events WHERE seq = ?", (target_seq,))
                return {"mode": mode, "affected_seq": target_seq}

            # truncate_tail
            target_seq = int(rows[-1]["seq"])
            conn.execute("DELETE FROM audit_events WHERE seq = ?", (target_seq,))
            return {"mode": mode, "affected_seq": target_seq}
