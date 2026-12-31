"""HTTP request/response Pydantic schemas for the Interlock API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel


class ApprovalDecisionRequest(BaseModel):
    operator_note: str | None = None
    confirmation_code: str | None = None


class ApprovalDenyRequest(BaseModel):
    operator_note: str | None = None


class TamperRequest(BaseModel):
    mode: Literal["modify", "delete_middle", "truncate_tail"] = "modify"
    seq: int | None = None
