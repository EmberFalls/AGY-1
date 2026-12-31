"""Slice F7 tests: operator console HTML landmarks, DOM/API contract alignment, and zero-CDN check."""

from __future__ import annotations

import re
from pathlib import Path
from fastapi.testclient import TestClient

from interlock.api.app import create_app


def test_ui_serves_offline_console_and_matches_api_contract(tmp_path: Path, policy_path: Path) -> None:
    app = create_app(
        db_path=tmp_path / "interlock.db",
        policy_path=policy_path,
        hmac_secret=b"u" * 32,
        workspace_root=tmp_path,
    )
    with TestClient(app) as client:
        r = client.get("/")
        assert r.status_code == 200
        assert "text/html" in r.headers["content-type"]
        html = r.text

        # Required console landmarks and controls
        for landmark in (
            "pipelineFlow",
            "Approval Queue",
            "Scenario Replay",
            "Run Full Red-Team Suite",
            "Custom Policy Simulator",
            "Hash-Chained Audit Ledger",
            "Verify Integrity",
            "Simulate SQLite Tamper",
            "kpiIntegrity",
        ):
            assert landmark in html, f"Missing UI landmark: {landmark}"

        # Strict offline check: zero external http:// or https:// script/link tags
        external_tags = re.findall(
            r'<(?:script|link)\b[^>]+(?:src|href)\s*=\s*["\']https?://[^"\']+["\']',
            html,
            flags=re.IGNORECASE,
        )
        assert external_tags == [], f"External CDN tags found: {external_tags}"

        js_resp = client.get("/static/app.js")
        assert js_resp.status_code == 200
        js = js_resp.text
        assert len(js) > 100

        css_resp = client.get("/static/styles.css")
        assert css_resp.status_code == 200
        assert len(css_resp.text) > 100

        # Verify every DOM ID referenced by getElementById(...) exists in index.html
        html_ids = set(re.findall(r'id="([^"]+)"', html))
        js_ids = set(re.findall(r'getElementById\("([^"]+)"\)', js))
        missing_ids = js_ids - html_ids
        assert not missing_ids, f"app.js references missing DOM IDs: {missing_ids}"

        # Verify key interactive controls exist in app.js
        for label in (
            "Replay Approved Call",
            "Mutate Args &amp; Replay (Attack)",
            "ttl-countdown",
            "startTtlCountdown",
        ):
            assert label in js, f"Missing interactive control in app.js: {label}"

        # Verify every static /api/v1/... path called by app.js is registered in FastAPI OpenAPI schema
        registered_paths = set(app.openapi()["paths"].keys())
        called_paths = {
            p.split("?", 1)[0]
            for p in re.findall(r'fetchJson\("(/api/v1/[^"]+)"', js)
        }
        assert called_paths, "Expected app.js to call /api/v1/* endpoints"
        unmatched = called_paths - registered_paths
        assert not unmatched, f"app.js calls unregistered API paths: {unmatched}"
