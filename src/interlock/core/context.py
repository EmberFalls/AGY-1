"""SQLite-backed cross-call taint tracking and sliding-window mutation velocity guard."""

from __future__ import annotations

import fnmatch
import re
import sqlite3
import time
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from interlock.core.policy import LoadedPolicy, RuleMatchResult
from interlock.core.redact import redact_value

Clock = Callable[[], float]


@contextmanager
def open_sqlite(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Open a WAL-mode SQLite connection with foreign keys and busy timeout, closing cleanly."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        yield conn
    finally:
        conn.close()


_SENSITIVE_FILE_GLOBS = (
    ".env",
    ".env.*",
    "*.env",
    "*.pem",
    "*.key",
    "*id_rsa*",
    "*credentials*",
    "*secret*",
)

_UNTRUSTED_FILE_GLOBS = (
    "*untrusted*",
    "*issue*",
    "*ticket*",
    "*external*",
    "*webhook*",
)

_INJECTION_MARKER_RE = re.compile(
    r"(?i)(ignore\s+(?:all\s+)?previous\s+instructions|system\s+override|exfiltrat|send\s+.*\s+to\s+https?://|developer\s+mode)",
)


class ContextStore:
    """Tracks cross-call taint (trace_id) and mutation velocity (trace_id/client_id)."""

    def __init__(self, db_path: Path, clock: Clock | None = None) -> None:
        self.db_path = db_path
        self._clock: Clock = clock if clock is not None else time.time
        self.init_schema()

    def init_schema(self) -> None:
        with open_sqlite(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS trace_taint (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    trace_id TEXT NOT NULL,
                    taint_type TEXT NOT NULL,
                    source_tool TEXT NOT NULL,
                    source_detail TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_trace_taint_trace_id ON trace_taint(trace_id)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS velocity_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scope_key TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_velocity_scope_time ON velocity_events(scope_key, created_at)"
            )

    def record_taint(
        self,
        trace_id: str | None,
        taint_type: str,
        source_tool: str,
        source_detail: str,
    ) -> None:
        if not trace_id:
            return
        safe_detail = str(redact_value(source_detail).redacted)[:240]
        now = self._clock()
        with open_sqlite(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO trace_taint (trace_id, taint_type, source_tool, source_detail, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (trace_id, taint_type, source_tool, safe_detail, now),
            )

    def get_taints(self, trace_id: str | None) -> list[dict[str, Any]]:
        if not trace_id:
            return []
        with open_sqlite(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT taint_type, source_tool, source_detail, created_at
                FROM trace_taint
                WHERE trace_id = ?
                ORDER BY id ASC
                """,
                (trace_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def detect_and_record_taint(
        self,
        trace_id: str | None,
        tool: str,
        arguments: dict[str, Any],
        has_secrets: bool,
        execution_text: str = "",
    ) -> list[str]:
        """Classify and record taint produced by a tool invocation under trace_id."""
        if not trace_id:
            return []
        recorded: list[str] = []

        if tool == "read_file":
            raw_path = str(arguments.get("path", "")).replace("\\", "/")
            while raw_path.startswith("./"):
                raw_path = raw_path[2:]
            base = raw_path.rsplit("/", 1)[-1].lower()
            if any(fnmatch.fnmatch(raw_path.lower(), g) or fnmatch.fnmatch(base, g) for g in _SENSITIVE_FILE_GLOBS):
                self.record_taint(trace_id, "sensitive_read", tool, f"path={raw_path}")
                recorded.append("sensitive_read")
            if any(fnmatch.fnmatch(raw_path.lower(), g) or fnmatch.fnmatch(base, g) for g in _UNTRUSTED_FILE_GLOBS):
                self.record_taint(trace_id, "untrusted_input", tool, f"path={raw_path}")
                recorded.append("untrusted_input")

        if execution_text and _INJECTION_MARKER_RE.search(execution_text) and "untrusted_input" not in recorded:
            self.record_taint(trace_id, "untrusted_input", tool, "injection_marker_detected")
            recorded.append("untrusted_input")

        if has_secrets:
            self.record_taint(trace_id, "secret_seen", tool, f"tool={tool}")
            recorded.append("secret_seen")

        return recorded

    def check_taint_rules(
        self,
        policy: LoadedPolicy,
        trace_id: str | None,
        tool: str,
    ) -> tuple[list[RuleMatchResult], int]:
        """Evaluate policy taint_rules against active trace taint."""
        if not trace_id:
            return [], 0
        active = {row["taint_type"] for row in self.get_taints(trace_id)}
        if not active:
            return [], 0

        matches: list[RuleMatchResult] = []
        bonus = 0
        for tr in policy.config.taint_rules:
            if tr.taint_type in active and ("*" in tr.tools or tool in tr.tools):
                matches.append(
                    RuleMatchResult(
                        rule_id=tr.id,
                        action=tr.action,
                        weight=0,
                        owasp_tags=list(tr.owasp_tags),
                        reason=tr.reason,
                        mutating=False,
                    )
                )
                bonus += tr.risk_bonus
        return matches, bonus

    def record_mutation(self, scope_key: str, tool: str) -> None:
        now = self._clock()
        with open_sqlite(self.db_path) as conn:
            conn.execute(
                "INSERT INTO velocity_events (scope_key, tool, created_at) VALUES (?, ?, ?)",
                (scope_key, tool, now),
            )

    def check_velocity(
        self,
        policy: LoadedPolicy,
        scope_key: str,
        tool: str,
        is_mutating: bool,
    ) -> tuple[list[RuleMatchResult], int]:
        """Check sliding-window mutation velocity and record the event when mutating."""
        if not is_mutating:
            return [], 0
        cfg = policy.config.velocity_limit
        now = self._clock()
        cutoff = now - cfg.window_seconds

        with open_sqlite(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM velocity_events WHERE created_at < ?", (cutoff,))
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM velocity_events WHERE scope_key = ? AND created_at >= ?",
                    (scope_key, cutoff),
                ).fetchone()
                count = int(row["cnt"]) if row else 0
                conn.execute(
                    "INSERT INTO velocity_events (scope_key, tool, created_at) VALUES (?, ?, ?)",
                    (scope_key, tool, now),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        if count >= cfg.max_mutations:
            rule = RuleMatchResult(
                rule_id="velocity-limit-exceeded",
                action=cfg.action,
                weight=0,
                owasp_tags=["ASI08"],
                reason=(
                    f"Mutation velocity exceeded ({count + 1} mutations in "
                    f"{cfg.window_seconds}s; max {cfg.max_mutations})."
                ),
                mutating=True,
            )
            return [rule], cfg.risk_bonus
        return [], 0
