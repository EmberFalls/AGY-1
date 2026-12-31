"""FastAPI app factory with lifespan initialization and static UI mounting."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from interlock.api.routes import STATIC_DIR, router
from interlock.core.engine import DEFAULT_POLICY_PATH, InterlockEngine


def create_app(
    db_path: Path | None = None,
    policy_path: Path | None = None,
    hmac_secret: bytes | None = None,
    demo_mode: bool | None = None,
    workspace_root: Path | None = None,
) -> FastAPI:
    """Create and configure an Interlock FastAPI application instance."""
    resolved_db = Path(db_path) if db_path is not None else Path("data/interlock.db")
    resolved_policy = Path(policy_path) if policy_path is not None else DEFAULT_POLICY_PATH

    if demo_mode is None:
        env_demo = os.environ.get("INTERLOCK_DEMO_MODE", "1").strip().lower()
        resolved_demo = env_demo not in ("0", "false", "no", "off")
    else:
        resolved_demo = demo_mode

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = InterlockEngine(
            db_path=resolved_db,
            policy_path=resolved_policy,
            workspace_root=workspace_root,
            hmac_secret=hmac_secret,
            demo_mode=resolved_demo,
        )
        app.state.engine = engine
        try:
            yield
        finally:
            app.state.engine = None

    app = FastAPI(
        title="Interlock Firewall",
        version="0.1.0",
        description="Local-first pre-action security and approval firewall for AI agents and stateless MCP (2026-07-28).",
        lifespan=lifespan,
    )

    app.include_router(router)
    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    return app
