"""Single-use HMAC-SHA256 cryptographic approval gate with atomic SQLite consumption."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from interlock.core.context import open_sqlite

Clock = Callable[[], float]
_CONFIRM_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


class ApprovalError(Exception):
    """Typed error raised when approval creation, decision, or verification fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ApprovalRecord:
    """Serialized approval view safe for API responses (no raw secrets)."""

    approval_id: str
    request_id: str
    tool: str
    client_id: str
    trace_id: str | None
    canonical_args_hash: str
    peeled_args_hash: str
    policy_hash: str
    redacted_args: dict[str, Any]
    peel_trace: list[dict[str, Any]]
    highlights: list[dict[str, Any]]
    risk_score: int
    owasp_tags: list[str]
    reason: str
    status: str
    requires_confirmation_code: bool
    confirmation_code: str | None
    approval_handle: str | None
    created_at: float
    expires_at: float
    expires_at_iso: str
    remaining_ttl_seconds: int
    decided_at: float | None
    executed_at: float | None
    operator_note: str | None


def _iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load_or_create_secret(db_path: Path) -> bytes:
    key_path = db_path.parent / ".interlock_hmac_key"
    if key_path.exists():
        raw = key_path.read_bytes().strip()
        if len(raw) >= 32:
            return raw
    db_path.parent.mkdir(parents=True, exist_ok=True)
    generated = secrets.token_bytes(32)
    key_path.write_bytes(generated)
    return generated


def _generate_confirmation_code() -> str:
    return "".join(secrets.choice(_CONFIRM_ALPHABET) for _ in range(4))


class ApprovalStore:
    """Manages pending approvals, operator decisions, and single-use signed ticket consumption."""

    def __init__(
        self,
        db_path: Path,
        hmac_secret: bytes | None = None,
        clock: Clock | None = None,
        default_ttl_seconds: int = 300,
        high_risk_confirm_threshold: int = 75,
    ) -> None:
        self.db_path = db_path
        self._secret = hmac_secret if hmac_secret is not None else _load_or_create_secret(db_path)
        self._clock: Clock = clock if clock is not None else time.time
        self.default_ttl_seconds = default_ttl_seconds
        self.high_risk_confirm_threshold = high_risk_confirm_threshold
        self.init_schema()

    def init_schema(self) -> None:
        with open_sqlite(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    trace_id TEXT,
                    canonical_args_hash TEXT NOT NULL,
                    peeled_args_hash TEXT NOT NULL,
                    policy_hash TEXT NOT NULL,
                    redacted_args_json TEXT NOT NULL,
                    peel_trace_json TEXT NOT NULL,
                    highlights_json TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    owasp_tags_json TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('pending','approved','denied','expired','executed')),
                    confirmation_code TEXT,
                    handle_hmac TEXT,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    decided_at REAL,
                    executed_at REAL,
                    operator_note TEXT
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_approvals_status_created ON approvals(status, created_at DESC)"
            )

    def _compute_hmac(
        self,
        approval_id: str,
        tool: str,
        client_id: str,
        canonical_args_hash: str,
        peeled_args_hash: str,
        policy_hash: str,
        expires_at: float,
    ) -> str:
        payload = "|".join(
            [
                approval_id,
                tool,
                client_id,
                canonical_args_hash,
                peeled_args_hash,
                policy_hash,
                f"{expires_at:.6f}",
            ]
        )
        return hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def _row_to_record(self, row: Any, include_handle: bool = False) -> ApprovalRecord:
        now = self._clock()
        expires_at = float(row["expires_at"])
        remaining = max(0, int(expires_at - now)) if row["status"] in ("pending", "approved") else 0
        handle = None
        if include_handle and row["handle_hmac"]:
            handle = f"{row['approval_id']}.{row['handle_hmac']}"
        confirm_code = row["confirmation_code"]
        return ApprovalRecord(
            approval_id=row["approval_id"],
            request_id=row["request_id"],
            tool=row["tool"],
            client_id=row["client_id"],
            trace_id=row["trace_id"],
            canonical_args_hash=row["canonical_args_hash"],
            peeled_args_hash=row["peeled_args_hash"],
            policy_hash=row["policy_hash"],
            redacted_args=json.loads(row["redacted_args_json"]),
            peel_trace=json.loads(row["peel_trace_json"]),
            highlights=json.loads(row["highlights_json"]),
            risk_score=int(row["risk_score"]),
            owasp_tags=json.loads(row["owasp_tags_json"]),
            reason=row["reason"],
            status=row["status"],
            requires_confirmation_code=confirm_code is not None,
            confirmation_code=confirm_code,
            approval_handle=handle,
            created_at=float(row["created_at"]),
            expires_at=expires_at,
            expires_at_iso=_iso_utc(expires_at),
            remaining_ttl_seconds=remaining,
            decided_at=float(row["decided_at"]) if row["decided_at"] is not None else None,
            executed_at=float(row["executed_at"]) if row["executed_at"] is not None else None,
            operator_note=row["operator_note"],
        )

    def create_pending(
        self,
        *,
        request_id: str,
        tool: str,
        client_id: str,
        trace_id: str | None,
        canonical_args_hash: str,
        peeled_args_hash: str,
        policy_hash: str,
        redacted_args: dict[str, Any],
        peel_trace: list[dict[str, Any]],
        highlights: list[dict[str, Any]],
        risk_score: int,
        owasp_tags: list[str],
        reason: str,
        ttl_seconds: int | None = None,
    ) -> ApprovalRecord:
        now = self._clock()
        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl_seconds
        expires_at = now + ttl
        approval_id = f"apv_{secrets.token_hex(8)}"
        confirm_code = (
            _generate_confirmation_code()
            if risk_score >= self.high_risk_confirm_threshold
            else None
        )

        with open_sqlite(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO approvals (
                    approval_id, request_id, tool, client_id, trace_id,
                    canonical_args_hash, peeled_args_hash, policy_hash,
                    redacted_args_json, peel_trace_json, highlights_json,
                    risk_score, owasp_tags_json, reason, status,
                    confirmation_code, handle_hmac, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, NULL, ?, ?)
                """,
                (
                    approval_id,
                    request_id,
                    tool,
                    client_id,
                    trace_id,
                    canonical_args_hash,
                    peeled_args_hash,
                    policy_hash,
                    json.dumps(redacted_args, ensure_ascii=False),
                    json.dumps(peel_trace, ensure_ascii=False),
                    json.dumps(highlights, ensure_ascii=False),
                    int(risk_score),
                    json.dumps(owasp_tags, ensure_ascii=False),
                    reason,
                    confirm_code,
                    now,
                    expires_at,
                ),
            )
            row = conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
        return self._row_to_record(row, include_handle=False)

    def get(self, approval_id: str, include_handle: bool = False) -> ApprovalRecord | None:
        with open_sqlite(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
        return self._row_to_record(row, include_handle=include_handle) if row else None

    def list_approvals(
        self,
        status: str | None = None,
        limit: int = 100,
    ) -> list[ApprovalRecord]:
        with open_sqlite(self.db_path) as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM approvals WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM approvals ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        # Expose handle only when already approved so UI can run replay demo; never while pending.
        return [
            self._row_to_record(row, include_handle=(row["status"] == "approved"))
            for row in rows
        ]

    def approve(
        self,
        approval_id: str,
        operator_note: str | None = None,
        confirmation_code: str | None = None,
    ) -> ApprovalRecord:
        now = self._clock()
        with open_sqlite(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
                ).fetchone()
                if not row:
                    conn.execute("ROLLBACK")
                    raise ApprovalError("not_found", f"Approval '{approval_id}' not found.")

                if row["status"] != "pending":
                    conn.execute("ROLLBACK")
                    raise ApprovalError(
                        "invalid_state",
                        f"Approval '{approval_id}' cannot be approved from status '{row['status']}'.",
                    )

                expires_at = float(row["expires_at"])
                if expires_at <= now:
                    conn.execute(
                        "UPDATE approvals SET status = 'expired', decided_at = ? WHERE approval_id = ?",
                        (now, approval_id),
                    )
                    conn.execute("COMMIT")
                    raise ApprovalError("expired", f"Approval '{approval_id}' has expired.")

                expected_code = row["confirmation_code"]
                if expected_code is not None:
                    provided = (confirmation_code or "").strip().upper()
                    if not provided or not hmac.compare_digest(provided, expected_code):
                        conn.execute("ROLLBACK")
                        raise ApprovalError(
                            "confirmation_code_required",
                            "Exact 4-character confirmation_code is required to approve this high-risk action.",
                        )

                sig_hex = self._compute_hmac(
                    approval_id=row["approval_id"],
                    tool=row["tool"],
                    client_id=row["client_id"],
                    canonical_args_hash=row["canonical_args_hash"],
                    peeled_args_hash=row["peeled_args_hash"],
                    policy_hash=row["policy_hash"],
                    expires_at=expires_at,
                )
                cursor = conn.execute(
                    """
                    UPDATE approvals
                    SET status = 'approved', handle_hmac = ?, decided_at = ?, operator_note = ?
                    WHERE approval_id = ? AND status = 'pending'
                    """,
                    (sig_hex, now, operator_note, approval_id),
                )
                if cursor.rowcount != 1:
                    conn.execute("ROLLBACK")
                    raise ApprovalError("invalid_state", "Concurrent modification on approval.")
                updated = conn.execute(
                    "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
                ).fetchone()
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        return self._row_to_record(updated, include_handle=True)

    def deny(self, approval_id: str, operator_note: str | None = None) -> ApprovalRecord:
        now = self._clock()
        with open_sqlite(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
                ).fetchone()
                if not row:
                    conn.execute("ROLLBACK")
                    raise ApprovalError("not_found", f"Approval '{approval_id}' not found.")
                if row["status"] != "pending":
                    conn.execute("ROLLBACK")
                    raise ApprovalError(
                        "invalid_state",
                        f"Approval '{approval_id}' cannot be denied from status '{row['status']}'.",
                    )
                conn.execute(
                    """
                    UPDATE approvals
                    SET status = 'denied', decided_at = ?, operator_note = ?
                    WHERE approval_id = ? AND status = 'pending'
                    """,
                    (now, operator_note, approval_id),
                )
                updated = conn.execute(
                    "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
                ).fetchone()
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        return self._row_to_record(updated, include_handle=False)

    def verify_and_consume(
        self,
        *,
        handle: str,
        tool: str,
        client_id: str,
        canonical_args_hash: str,
        peeled_args_hash: str,
        policy_hash: str,
    ) -> ApprovalRecord:
        """Verify HMAC signature, exact binding, and atomically consume a single-use approval."""
        if not handle or "." not in handle:
            raise ApprovalError("invalid_signature", "Malformed approval handle format.")
        approval_id, provided_sig = handle.split(".", 1)
        if not approval_id.startswith("apv_") or not provided_sig:
            raise ApprovalError("invalid_signature", "Malformed approval handle format.")

        now = self._clock()
        with open_sqlite(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
                ).fetchone()
                if not row:
                    conn.execute("ROLLBACK")
                    raise ApprovalError("invalid_signature", "Unknown approval handle.")

                status = row["status"]
                if status == "executed":
                    conn.execute("ROLLBACK")
                    raise ApprovalError("already_used", "Approval handle has already been consumed.")
                if status in ("pending", "denied"):
                    conn.execute("ROLLBACK")
                    raise ApprovalError("not_approved", f"Approval status is '{status}', not 'approved'.")
                if status == "expired":
                    conn.execute("ROLLBACK")
                    raise ApprovalError("expired", "Approval handle has expired.")

                expires_at = float(row["expires_at"])
                if expires_at <= now:
                    conn.execute(
                        "UPDATE approvals SET status = 'expired' WHERE approval_id = ?",
                        (approval_id,),
                    )
                    conn.execute("COMMIT")
                    raise ApprovalError("expired", "Approval handle has expired.")

                stored_hmac = row["handle_hmac"] or ""
                if not stored_hmac or not hmac.compare_digest(provided_sig, stored_hmac):
                    conn.execute("ROLLBACK")
                    raise ApprovalError("invalid_signature", "Approval HMAC signature mismatch.")

                expected_hmac = self._compute_hmac(
                    approval_id=row["approval_id"],
                    tool=row["tool"],
                    client_id=row["client_id"],
                    canonical_args_hash=row["canonical_args_hash"],
                    peeled_args_hash=row["peeled_args_hash"],
                    policy_hash=row["policy_hash"],
                    expires_at=expires_at,
                )
                if not hmac.compare_digest(provided_sig, expected_hmac):
                    conn.execute("ROLLBACK")
                    raise ApprovalError("invalid_signature", "Approval HMAC recomputation mismatch.")

                if row["tool"] != tool:
                    conn.execute("ROLLBACK")
                    raise ApprovalError("tool_mismatch", "Approval handle is bound to a different tool.")
                if row["client_id"] != client_id:
                    conn.execute("ROLLBACK")
                    raise ApprovalError("client_mismatch", "Approval handle is bound to a different clientId.")
                if row["policy_hash"] != policy_hash:
                    conn.execute("ROLLBACK")
                    raise ApprovalError("policy_drift", "Policy hash changed since approval was granted.")
                if (
                    row["canonical_args_hash"] != canonical_args_hash
                    or row["peeled_args_hash"] != peeled_args_hash
                ):
                    conn.execute("ROLLBACK")
                    raise ApprovalError(
                        "argument_mismatch",
                        "Tool arguments do not match the approved canonical/peeled digest.",
                    )

                cursor = conn.execute(
                    """
                    UPDATE approvals
                    SET status = 'executed', executed_at = ?
                    WHERE approval_id = ? AND status = 'approved' AND expires_at > ?
                    """,
                    (now, approval_id, now),
                )
                if cursor.rowcount != 1:
                    conn.execute("ROLLBACK")
                    raise ApprovalError("already_used", "Approval handle was already consumed concurrently.")

                updated = conn.execute(
                    "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
                ).fetchone()
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

        return self._row_to_record(updated, include_handle=False)
