"""Shared pytest fixtures for Interlock tests."""

from __future__ import annotations

from pathlib import Path
import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POLICY_PATH = REPO_ROOT / "policies" / "default.yaml"


class FakeClock:
    """Deterministic injectable clock for TTL and velocity window tests."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self._now = start

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> float:
        self._now += seconds
        return self._now


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def policy_path() -> Path:
    return DEFAULT_POLICY_PATH


@pytest.fixture
def workspace_dir(tmp_path: Path) -> Path:
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "src").mkdir()
    (ws / "README.md").write_text("# Demo Project\n", encoding="utf-8")
    (ws / "src" / "app.py").write_text("print('hello')\n", encoding="utf-8")
    return ws
