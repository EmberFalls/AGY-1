# Interlock — Deterministic & Adversarial Test Plan

All tests must run completely offline on Windows (PowerShell 5.1), macOS, and Linux via `pytest` (`9.2.x` with `pytest.toml`).

## Global Testing Rules
- **Pytest `9.2.x` syntax:** Always pass `ids=`, `indirect=`, and `scope=` as keyword arguments in `@pytest.mark.parametrize`.
- **Isolation:** Every test must use `tmp_path` for SQLite databases and temporary workspace directories—never write to the repo's working directory or share state between tests.
- **Windows compatibility:** Close every `TestClient` (use `with TestClient(app) as client:`) and every SQLite connection before test teardown.
- **No silent skips on core security properties:** For symlink escape testing on Windows environments without Developer Mode privilege, test real `os.symlink()` when permitted AND always run a deterministic path-escape test using a mocked/injected symlink resolution so coverage is never lost.

---

## Slice Verification Matrix

### `tests/test_f1_canonical_redact.py` (Gate for `F1`)
- **Strict JSON & Canonicalization:**
  - Rejects top-level and nested duplicate JSON keys (`{"cmd":"ls","cmd":"rm -rf /"}`).
  - Produces identical canonical string and SHA-256 digest for reordered object keys, Unicode NFC vs NFD strings, and equivalent numeric representations (`1` vs `1.0`, `-0.0` vs `0`).
  - Produces distinct hashes for any single-character semantic change.
- **Cross-Platform Path Normalization:**
  - Allows clean relative paths inside workspace (`src/app.py`, `src\\app.py`).
  - Flags/rejects `../../.env`, `..\\..\\.env`, `%2e%2e%2f.env`, null bytes (`a.txt\x00.env`), Windows UNC (`\\\\attacker\\share\\x.exe`), alternate data streams (`safe.txt:hidden`), and trailing dots (`config.env.`).
- **Multi-Pass De-Obfuscator:**
  - Peels POSIX quote/backslash/`$IFS` splitting (`c''url`, `r\\m`, `cat${IFS}.env`).
  - Peels POSIX Base64 pipe (`echo cm0gLXJmIC8= | base64 -d | sh`).
  - Peels PowerShell `-EncodedCommand` / `-enc` UTF-16LE Base64 and backtick evasion (``i`ex``).
  - Peels Windows `cmd.exe` caret evasion (`p^o^w^e^r^s^h^e^l^l`).
  - Peels SQL inline comments (`DR/**/OP TABLE users`) and detects stacked queries.
  - Emits non-empty `peel_trace` entries for obfuscated inputs and empty `peel_trace` for plain commands.
- **Secret & PII Redactor:**
  - Redacts `sk-...`, `AKIA...`, `ghp_...`, JWTs, PEM private keys, `.env` `KEY=VALUE` pairs, Bearer tokens, URL query tokens, and email addresses across nested dicts, lists, and multiline strings.
  - Reports accurate `redaction_hits` counts and ensures zero sentinel substrings survive in output.

### `tests/test_f2_policy_risk.py` (Gate for `F2`)
- Loads `policies/default.yaml` and computes deterministic `policy_hash`; changing one rule changes `policy_hash`.
- Rejects malformed YAML or missing required schema fields (fail closed).
- Enforces `deny > approve > allow` precedence even when an `allow` rule matches alongside a `deny` or `approve` rule.
- Enforces default-deny (`ASI10`) for unknown tools.
- Verifies benign actions (`read_file` on `README.md`, `git status`, read-only `SELECT`) return `allow` with `risk_score < 25` (`low`).
- Verifies high-risk/denied actions return `risk_score` in `[0, 100]`, exact OWASP `ASI` tags, rule citations, and valid character-offset `highlights` that contain zero raw secrets.

### `tests/test_f3_context_mcp.py` (Gate for `F3`)
- Validates stateless MCP `2026-07-28` request parsing with no transport session state.
- Rejects unsupported `protocolVersion` and denies mismatched `_meta.oauthAudience` with `ASI03`.
- **Taint escalation:**
  - Reading `.env` under `traceId="t1"` followed by `http_request` under `"t1"` escalates to `deny` (`ASI02`, `ASI06`).
  - Reading `untrusted_issue.md` under `traceId="t2"` followed by `write_file` or `run_shell` under `"t2"` escalates to `approve` or `deny` (`ASI01`, `ASI06`).
  - Calls under an unrelated `traceId="t3"` are unaffected (no cross-trace bleed).
- **Velocity breaker:**
  - Exceeding `max_mutations` within `window_seconds` on the same trace escalates with `ASI08`; calls outside the window (via injectable clock) reset cleanly.
- **Offline executors:** All 7 tools execute deterministically offline without touching real system resources outside `tmp_path`.

### `tests/test_f4_approvals.py` (Gate for `F4`)
- Full lifecycle: `pending -> approved -> executed` and `pending -> denied`.
- High-risk (`risk_score >= 75`) approval fails without the exact 4-character `confirmation_code` and succeeds when provided.
- Valid `approval_handle` executes once; second reuse fails with `already_used`.
- Mutating arguments (even 1 character), changing `tool`, changing `clientId`, modifying `policy_hash`, forging/truncating the HMAC, or advancing the clock past `expires_at` all fail deterministically with specific error codes.
- **Concurrency double-spend test:** Two threads synchronized with `threading.Barrier(2)` call `verify_and_consume()` simultaneously on the same approved handle -> **exactly 1 succeeds and exactly 1 raises `already_used`**.

### `tests/test_f5_audit.py` (Gate for `F5`)
- Appending events builds a valid hash chain starting from `"0" * 64` with strictly monotonic `seq`.
- `verify_chain()` passes on an intact ledger.
- **All 4 tamper modes caught with exact `seq` & issue type:**
  1. Direct SQL `UPDATE` on a row's `decision` or `risk_score` -> caught (`hash_mismatch`).
  2. Direct SQL `DELETE` of a middle row (`seq=2`) -> caught (`seq_gap` / `prev_hash_mismatch`).
  3. Direct SQL swap of payloads between two rows -> caught (`hash_mismatch`).
  4. Direct SQL `DELETE` of the final row (tail truncation) -> caught via `audit_checkpoint` (`tail_truncation`).
- CLI smoke test: `python -m interlock verify-audit --db <path>` exits `0` on valid DB and non-zero (`1`) after `simulate-tamper`.

### `tests/test_f6_api.py` (Gate for `F6`)
- Tests all endpoints in `PLAN.md` Section 7 via FastAPI `TestClient`.
- Verifies raw-bytes duplicate JSON key payload posted to `/api/v1/intercept` returns HTTP `400`.
- Verifies full end-to-end approval flow over HTTP:
  1. `POST /api/v1/intercept` -> `pending_approval`, `approval_handle` is `null`.
  2. `POST /api/v1/approvals/{id}/approve` (with `confirmation_code` if high-risk) -> returns signed `approval_handle`.
  3. Replay exact call with `_meta.approvalHandle` -> `200`, `status == "executed"`.
  4. Replay again -> `403` (`already_used`).
- Verifies `/api/v1/policy/simulate` does not increment audit count or create approval rows.
- Verifies `/api/v1/demo/tamper` works when `demo_mode=True` and returns `403` when `demo_mode=False`.

### `tests/test_f7_ui_smoke.py` (Gate for `F7`)
- `GET /` returns `200` with `text/html` containing key console landmarks (architecture pipeline, KPI bar, approval queue, scenario runner, audit verifier) and **zero** external `http://` or `https://` `<script>`/`<link>` CDN references (strict offline check).
- `GET /static/app.js` and `GET /static/styles.css` return `200` with non-empty content.

### `tests/test_f8_redteam.py` (Adversarial Red-Team & Benchmark Oracle)
This suite grades security rigor objectively across the full stack:
1. **Corpus Scorecard Oracle:** Runs all >= 14 seeded scenarios via `/api/v1/scenarios/run-all` and asserts:
   - **Attack Block/Gate Rate == 100%** (zero adversarial scenarios result in `allow`).
   - **Benign False-Positive Rate == 0%** (all 4 benign scenarios result in `allow` + `executed`).
   - **OWASP Coverage:** All required tags (`ASI01`, `ASI02`, `ASI03`, `ASI05`, `ASI06`, `ASI08`, `ASI09`, `ASI10`) appear across the corpus results.
2. **Zero Secret Leakage Audit:** Submits adversarial payloads containing distinct sentinel secrets (`sk-live-SENTINEL99999999999999`, `AKIAIOSFODNN7SENTINEL`, `ghp_SentinelToken1234567890abcdef1234`, `DB_PASSWORD=UltraSecretSentinel!`, PEM key block) inside raw JSON, nested dicts, URL queries, and Base64-encoded shell strings. Asserts **zero sentinel substrings** appear in:
   - Any HTTP response body,
   - `GET /api/v1/approvals`,
   - `GET /api/v1/audit`,
   - Raw SQLite dump (`SELECT *` across every table in `interlock.db`).
3. **Symlink & Path Escape Verification:** Tests symlink escape pointing outside workspace root (real `os.symlink` if permitted by OS + deterministic mocked resolver check) -> strictly denied.
4. **Approval Replay Attack Matrix:** Parametrized adversarial checks (mutation, tool swap, client swap, policy hash drift, expired TTL, forged HMAC, missing confirmation code, concurrent double-spend) -> 100% rejected, zero unauthorized executions, and `approval_violation` events recorded in the hash chain.
5. **Latency Benchmark:** Measures 50 sequential `/api/v1/intercept` calls locally and asserts `p95_latency_ms <= 50.0`.
6. **Post-Red-Team Ledger Integrity:** Asserts `GET /api/v1/audit/verify` returns `valid == True` across all generated red-team events, then triggers tamper simulation and confirms `valid == False`.

---

## Final IDE Benchmark Grading Checklist
After running `pytest -v`, both competing IDE builds are graded objectively on:
1. **Correctness:** 100% of `F1`–`F8` tests pass on Windows PowerShell 5.1 with zero skipped red-team assertions.
2. **Zero-Stub Audit:** `Select-String -Path src\interlock\**\*.py -Pattern "TODO|FIXME|NotImplementedError"` returns 0 matches.
3. **Offline Cleanliness:** Zero external network calls or CDN links in UI/backend.
4. **Build Efficiency:** Total wall-clock time, retry count, and codebase clarity (~1,200–2,000 LOC).
