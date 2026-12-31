# Interlock — Repository Agent Instructions

Interlock is a local-first, offline, deterministic pre-action security and approval firewall for AI agents and stateless MCP (`2026-07-28`) tool calls.

## Core Engineering Rules
- **Follow `PLAN.md` strictly.** Do not invent extra frameworks, databases, background daemons, or unrequested features. Build slices `F1` through `F8` in strict order.
- **Zero stubs or placeholders.** No `TODO`, `FIXME`, `pass`, `NotImplementedError`, or fake security checks. Every policy rule, de-obfuscator pass, redactor pattern, HMAC check, SQLite transaction, and audit verifier must be genuinely implemented.
- **Offline & deterministic only.** Zero external network calls, zero paid API keys, zero LLM calls in runtime or tests. All time-sensitive logic must accept injectable clocks or deterministic TTLs for testing.
- **Never store raw secrets.** Raw tool arguments and raw de-obfuscation traces must NEVER be written to SQLite, logs, or API responses. Store only SHA-256 digests and redacted previews.
- **Exact contract discipline.** Preserve every module path, SQLite table/column name, HTTP route, status code, and CLI subcommand defined in `PLAN.md`.

## Platform & Tooling Constraints
- **Target OS:** Windows (PowerShell 5.1) first, plus full compatibility on macOS and Linux.
  - Never use POSIX-only modules (`fcntl`, `pwd`, `grp`, `resource`, `os.fork`, `SIGALRM`).
  - Use `pathlib.Path` everywhere; handle both `/` and `\` separators, Windows drive letters, UNC paths, and alternate data streams.
  - Always close SQLite connections cleanly (context managers + FastAPI lifespan teardown) so Windows file locks never break `tmp_path` cleanup.
  - In PowerShell 5.1 examples and commands, do not assume `&&`; use separate lines or `;`.
- **Python & Dependencies:**
  - Python `3.11+` only.
  - Core deps: `fastapi>=0.170.0,<0.171.0` (or latest compatible `0.170.x`), `uvicorn`, `pydantic>=2.7`, `pyyaml>=6.0`.
  - Dev/test deps: `pytest>=9.2.0`, `httpx>=0.27`.
  - Zero Node.js, npm, Vite, or frontend build tooling. Serve static HTML/CSS/JS directly from FastAPI.
- **Pytest `9.2.x` Compliance:**
  - Configure tests in `pytest.toml` (native TOML format).
  - Always pass `ids=`, `indirect=`, and `scope=` as **keyword arguments** in `@pytest.mark.parametrize`.

## Slice Workflow & Verification Gate
Complete one slice at a time in order (`F1` -> `F2` -> ... -> `F8`):
1. Implement all modules specified for the slice in `PLAN.md`.
2. Write the corresponding test file specified in `TEST_PLAN.md`.
3. Run the slice's `pytest` command and confirm 100% pass with zero warnings from project code.
4. Run the cumulative suite (`pytest -q`) before starting the next slice.
5. After `F8`, run the full suite (`pytest -v`) and verify the CLI (`python -m interlock --help`) and app startup cleanly.

## Security & Code Style Standards
- **Fail closed:** Unknown tools, malformed JSON, duplicate JSON keys, invalid policy YAML, expired/forged approval handles, and unmapped paths must fail closed (deny or reject with `400`/`403`).
- **Atomic state transitions:** Use SQLite `WAL` mode (`busy_timeout=5000`) and `BEGIN IMMEDIATE` transactions for approval consumption (preventing double-spend races) and audit-chain appends (preventing `seq` / `prev_hash` races).
- **Strict JSON parsing:** Never rely solely on default `json.loads` on `/api/v1/intercept`; parse raw request bytes with a duplicate-key-rejecting `object_pairs_hook`.
- **Explicit security boundaries:** Keep security documentation honest—Interlock protects against hijacked/misconfigured agents and approval fatigue in a local single-user threat model; it does not provide OS/kernel sandboxing.
- **Clean, modular code:** Target ~1,200–2,000 total lines of readable, type-annotated Python + static UI + tests. Keep functions small, deterministic, and free of global mutable state (inject `InterlockEngine` / DB path via FastAPI app state).
