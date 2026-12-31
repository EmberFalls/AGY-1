# Interlock

**Interlock** is a local-first, offline, deterministic pre-action security and approval firewall for AI coding agents and stateless MCP (`2026-07-28`) tool calls.

## Architecture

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

## Quickstart (Windows PowerShell 5.1)

```powershell
# Run the full test suite (no external network required)
$env:PYTHONPATH = "src"
python -m pytest -v

# Start the firewall and operator console on http://127.0.0.1:8080
python -m interlock serve --host 127.0.0.1 --port 8080 --db data/interlock.db --policy policies/default.yaml

# Verify audit chain integrity via CLI
python -m interlock verify-audit --db data/interlock.db

# Run the seeded red-team corpus via CLI
python -m interlock run-scenarios --db data/interlock.db
```

## 3-Minute Demo Script

1. Open `http://127.0.0.1:8080` in your browser.
2. Click **Run Full Red-Team Suite** to execute all 14 seeded benign and adversarial scenarios and inspect the live KPI bar (`100%` attack block/gate rate, `0%` benign false positives).
3. In the **Approval Queue**, inspect a gated call's `0-100` risk bar, OWASP `ASI` badges, redacted preview, and expandable peel trace. Enter the 4-character confirmation code if high-risk and click **Approve**.
4. Click **Replay Approved Call** to execute once, then try **Mutate Args & Replay (Attack)** to confirm the single-use HMAC ticket rejects tampered arguments with HTTP `403`.
5. In the **Hash-Chained Audit Ledger**, click **Verify Integrity** (`VERIFIED`), choose **Truncate Tail**, click **Simulate SQLite Tamper**, and observe immediate `TAMPERED` detection.

## Security Boundary

- **Defends against:** Indirect prompt injection (`ASI01`), obfuscated tool misuse (`ASI02`), privilege/audience drift (`ASI03`), unexpected shell/code execution (`ASI05`), context/secret leakage (`ASI06`), runaway mutation loops (`ASI08`), operator approval fatigue/replay (`ASI09`), and rogue unauthorized tool calls (`ASI10`).
- **Does NOT defend against:** A compromised local OS account with direct shell/disk write access outside Interlock (an OS attacker could bypass the proxy or erase both the SQLite database and local HMAC key unless audit checkpoints are exported externally).
