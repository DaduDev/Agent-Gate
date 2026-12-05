"""Policy CRUD endpoints for per-tenant tool governance."""

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agent_gate.core.circuit_breaker import AccessLevel
from agent_gate.core.policy_engine import CachedPolicy, PolicyCache
from agent_gate.db.models import ToolPolicy

router = APIRouter(prefix="/v1/policies", tags=["policies"])


class PolicyUpsertRequest(BaseModel):
    """Payload for creating or updating a tool policy."""

    access_level: AccessLevel
    enabled: bool = True
    require_approval: bool = False
    max_calls_per_run: int = Field(default=5, ge=1)
    max_budget_micros: int | None = Field(default=None, ge=0)
    param_schema: dict[str, Any] = Field(default_factory=dict)


class PolicyResponse(BaseModel):
    """Serialized representation of a persisted tool policy."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    tenant_id: str
    tool_name: str
    access_level: AccessLevel
    enabled: bool
    require_approval: bool
    max_calls_per_run: int
    max_budget_micros: int | None
    param_schema: dict[str, Any]
    updated_at: datetime


@router.put("/{tenant_id}/{tool_name}", response_model=PolicyResponse)
async def upsert_policy(
    tenant_id: str,
    tool_name: str,
    payload: PolicyUpsertRequest,
    request: Request,
) -> PolicyResponse:
    """Create or update a deterministic tool policy for a tenant and tool."""
    session_factory: async_sessionmaker[AsyncSession] = request.app.state.sessionmaker

    async with session_factory() as session, session.begin():
        stmt = (
            pg_insert(ToolPolicy)
            .values(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                tool_name=tool_name,
                access_level=payload.access_level.value,
                enabled=payload.enabled,
                require_approval=payload.require_approval,
                max_calls_per_run=payload.max_calls_per_run,
                max_budget_micros=payload.max_budget_micros,
                param_schema=payload.param_schema,
            )
            .on_conflict_do_update(
                constraint="uq_tool_policies_tenant_tool",
                set_={
                    "access_level": payload.access_level.value,
                    "enabled": payload.enabled,
                    "require_approval": payload.require_approval,
                    "max_calls_per_run": payload.max_calls_per_run,
                    "max_budget_micros": payload.max_budget_micros,
                    "param_schema": payload.param_schema,
                    "updated_at": func.now(),
                },
            )
            .returning(ToolPolicy)
        )
        policy = (await session.execute(stmt)).scalar_one()
        response = PolicyResponse.model_validate(policy)
        snapshot = CachedPolicy.from_model(policy)

    policy_cache: PolicyCache | None = getattr(request.app.state, "policy_cache", None)
    if policy_cache is not None:
        policy_cache.invalidate(tenant_id, tool_name)
        policy_cache.set(tenant_id, tool_name, snapshot)

    return response
