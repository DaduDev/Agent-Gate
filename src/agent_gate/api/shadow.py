"""Shadow canary scheduling and trajectory diff API endpoints."""

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agent_gate.core.circuit_breaker import AccessLevel
from agent_gate.core.policy_engine import ExecutionMode
from agent_gate.core.shadow_diff import (
    DiffNotFoundError,
    ShadowQueueFullError,
    ShadowRunConflictError,
    ShadowRunner,
    ShadowStepSpec,
    compute_trajectory_diff,
)
from agent_gate.db.models import ShadowDiff, ToolInvocation

router = APIRouter(prefix="/v1/runs", tags=["shadow"])


class ShadowStepInput(BaseModel):
    """Single candidate tool step to run in shadow mode."""

    tool_name: str = Field(min_length=1)
    caller_role: AccessLevel
    args: dict[str, Any] = Field(default_factory=dict)
    downstream_url: str = Field(min_length=1)
    estimated_cost_micros: int = Field(default=0, ge=0)
    step_index: int | None = Field(default=None, ge=0)
    timeout_seconds: float | None = Field(default=None, gt=0)


class ShadowRunRequest(BaseModel):
    """Request body for POST /v1/runs/{live_run_id}/shadow."""

    tenant_id: str = Field(min_length=1)
    candidate_version: str = Field(min_length=1)
    shadow_run_id: str | None = None
    steps: list[ShadowStepInput] = Field(min_length=1)


class ShadowScheduledResponse(BaseModel):
    """202 Accepted response when a shadow canary run is scheduled."""

    live_run_id: str
    shadow_run_id: str
    candidate_version: str
    status: str = "scheduled"


class ShadowDiffResponse(BaseModel):
    """Serialized trajectory comparison summary between live and shadow runs."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    tenant_id: str
    live_run_id: str
    shadow_run_id: str
    candidate_version: str
    tool_sequence_match: bool
    diff_summary: dict[str, Any]
    live_cost_micros: int
    shadow_cost_micros: int
    cost_delta_micros: int
    live_latency_ms: float
    shadow_latency_ms: float
    latency_delta_ms: float
    created_at: datetime

    @classmethod
    def from_model(cls, row: ShadowDiff) -> "ShadowDiffResponse":
        """Build response including computed cost and latency deltas."""
        return cls(
            id=row.id,
            tenant_id=row.tenant_id,
            live_run_id=row.live_run_id,
            shadow_run_id=row.shadow_run_id,
            candidate_version=row.candidate_version,
            tool_sequence_match=row.tool_sequence_match,
            diff_summary=row.diff_summary,
            live_cost_micros=row.live_cost_micros,
            shadow_cost_micros=row.shadow_cost_micros,
            cost_delta_micros=row.shadow_cost_micros - row.live_cost_micros,
            live_latency_ms=row.live_latency_ms,
            shadow_latency_ms=row.shadow_latency_ms,
            latency_delta_ms=row.shadow_latency_ms - row.live_latency_ms,
            created_at=row.created_at,
        )


@router.post(
    "/{live_run_id}/shadow",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=ShadowScheduledResponse,
)
async def schedule_shadow_run(
    live_run_id: str,
    payload: ShadowRunRequest,
    request: Request,
) -> ShadowScheduledResponse:
    """Validate the live run exists for tenant_id and schedule a shadow canary run."""
    session_factory: async_sessionmaker[AsyncSession] = request.app.state.sessionmaker
    shadow_runner: ShadowRunner = request.app.state.shadow_runner

    resolved_shadow_run_id = (
        payload.shadow_run_id.strip()
        if payload.shadow_run_id and payload.shadow_run_id.strip()
        else f"shadow-{uuid.uuid4().hex}"
    )

    async with session_factory() as session:
        live_stmt = (
            select(ToolInvocation.id)
            .where(
                ToolInvocation.tenant_id == payload.tenant_id,
                ToolInvocation.run_id == live_run_id,
                ToolInvocation.mode == ExecutionMode.LIVE.value,
            )
            .limit(1)
        )
        live_exists = (await session.execute(live_stmt)).scalar_one_or_none()
        if live_exists is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Live run not found for tenant",
            )

        dup_stmt = (
            select(ToolInvocation.id)
            .where(
                ToolInvocation.tenant_id == payload.tenant_id,
                ToolInvocation.run_id == resolved_shadow_run_id,
                ToolInvocation.mode == ExecutionMode.SHADOW.value,
            )
            .limit(1)
        )
        shadow_exists = (await session.execute(dup_stmt)).scalar_one_or_none()
        if shadow_exists is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Shadow run ID already exists for tenant",
            )

    step_specs = [
        ShadowStepSpec(
            tool_name=step.tool_name,
            caller_role=step.caller_role,
            args=step.args,
            downstream_url=step.downstream_url,
            estimated_cost_micros=step.estimated_cost_micros,
            step_index=step.step_index,
            timeout_seconds=step.timeout_seconds,
        )
        for step in payload.steps
    ]

    try:
        shadow_runner.schedule_shadow_run(
            tenant_id=payload.tenant_id,
            live_run_id=live_run_id,
            shadow_run_id=resolved_shadow_run_id,
            candidate_version=payload.candidate_version,
            steps=step_specs,
        )
    except ShadowRunConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Shadow run ID is already in progress",
        ) from exc
    except ShadowQueueFullError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="SHADOW_QUEUE_FULL",
            headers={"Retry-After": "1"},
        ) from exc

    return ShadowScheduledResponse(
        live_run_id=live_run_id,
        shadow_run_id=resolved_shadow_run_id,
        candidate_version=payload.candidate_version,
    )


@router.get("/{live_run_id}/diff", response_model=ShadowDiffResponse)
async def get_run_diff(
    live_run_id: str,
    request: Request,
    tenant_id: str = Query(..., min_length=1),
    shadow_run_id: str = Query(..., min_length=1),
    candidate_version: str | None = Query(default=None),
) -> ShadowDiffResponse:
    """Return a persisted ShadowDiff or compute and persist it on demand."""
    session_factory: async_sessionmaker[AsyncSession] = request.app.state.sessionmaker
    shadow_runner: ShadowRunner = request.app.state.shadow_runner

    if shadow_runner.is_in_flight(
        tenant_id=tenant_id,
        live_run_id=live_run_id,
        shadow_run_id=shadow_run_id,
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Shadow run is still in progress",
            headers={"Retry-After": "1"},
        )

    async with session_factory() as session:
        stmt = select(ShadowDiff).where(
            ShadowDiff.tenant_id == tenant_id,
            ShadowDiff.live_run_id == live_run_id,
            ShadowDiff.shadow_run_id == shadow_run_id,
        )
        if candidate_version is not None:
            stmt = stmt.where(ShadowDiff.candidate_version == candidate_version)
        stmt = stmt.order_by(ShadowDiff.created_at.desc()).limit(1)
        existing = (await session.execute(stmt)).scalar_one_or_none()

    if existing is not None:
        return ShadowDiffResponse.from_model(existing)

    try:
        computed = await compute_trajectory_diff(
            session_factory,
            tenant_id=tenant_id,
            live_run_id=live_run_id,
            shadow_run_id=shadow_run_id,
            candidate_version=candidate_version or "unknown",
        )
    except DiffNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Trajectory diff not found for tenant",
        ) from exc

    return ShadowDiffResponse.from_model(computed)
