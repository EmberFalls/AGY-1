"""Command-line interface for Interlock."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from interlock.core.audit import AuditLedger


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="interlock",
        description="Interlock: local-first pre-action security firewall for AI agents and MCP.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the Interlock FastAPI firewall and operator console.")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    p_serve.add_argument("--db", default="data/interlock.db", help="Path to SQLite database file")
    p_serve.add_argument("--policy", default="policies/default.yaml", help="Path to policy YAML file")

    p_verify = sub.add_parser("verify-audit", help="Verify the SHA-256 hash-chained audit ledger.")
    p_verify.add_argument("--db", default="data/interlock.db", help="Path to SQLite database file")

    p_tamper = sub.add_parser("simulate-tamper", help="Corrupt audit_events to demonstrate tamper detection.")
    p_tamper.add_argument("--db", default="data/interlock.db", help="Path to SQLite database file")
    p_tamper.add_argument(
        "--mode",
        choices=["modify", "delete_middle", "truncate_tail"],
        default="modify",
        help="Tamper mode",
    )
    p_tamper.add_argument("--seq", type=int, default=None, help="Optional target sequence number")

    p_scenarios = sub.add_parser("run-scenarios", help="Run the seeded benign + adversarial scenario corpus.")
    p_scenarios.add_argument("--db", default="data/interlock.db", help="Path to SQLite database file")
    p_scenarios.add_argument("--policy", default="policies/default.yaml", help="Path to policy YAML file")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        import uvicorn

        from interlock.api.app import create_app

        app = create_app(
            db_path=Path(args.db),
            policy_path=Path(args.policy),
        )
        uvicorn.run(app, host=args.host, port=args.port)
        return 0

    if args.command == "verify-audit":
        ledger = AuditLedger(Path(args.db))
        result = ledger.verify_chain()
        payload = {
            "valid": result.valid,
            "checked_count": result.checked_count,
            "issues": [
                {"seq": i.seq, "issue_type": i.issue_type, "detail": i.detail}
                for i in result.issues
            ],
        }
        print(json.dumps(payload, indent=2))
        return 0 if result.valid else 1

    if args.command == "simulate-tamper":
        ledger = AuditLedger(Path(args.db))
        outcome = ledger.simulate_tamper(mode=args.mode, seq=args.seq)
        print(json.dumps(outcome, indent=2))
        return 0

    if args.command == "run-scenarios":
        from interlock.core.engine import InterlockEngine
        from interlock.scenarios.corpus import run_all_scenarios

        engine = InterlockEngine(
            db_path=Path(args.db),
            policy_path=Path(args.policy),
        )
        result = run_all_scenarios(engine)
        print(json.dumps(result["scorecard"], indent=2))
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
