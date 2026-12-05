"""SQLAlchemy 2.0 async ORM models for agent-gate."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Double,
    Index,
    Integer,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Declarative base for all agent-gate ORM models."""


class ToolPolicy(Base):
    """Per-tenant deterministic policy governing a tool's execution."""

    __tablename__ = "tool_policies"
    __table_args__ = (
        CheckConstraint(
            "access_level IN ('read', 'write', 'admin')",
            name="ck_tool_policies_access_level",
        ),
        UniqueConstraint(
            "tenant_id",
            "tool_name",
            name="uq_tool_policies_tenant_tool",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    tool_name: Mapped[str] = mapped_column(Text, nullable=False)
    access_level: Mapped[str] = mapped_column(Text, nullable=False)
    enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    require_approval: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    max_calls_per_run: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=5,
        server_default=text("5"),
    )
    max_budget_micros: Mapped[int | None] = mapped_column(
        BigInteger,
        nullable=True,
        default=None,
    )
    param_schema: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class ToolInvocation(Base):
    """Append-only audit ledger entry for every tool invocation."""

    __tablename__ = "tool_invocations"
    __table_args__ = (
        CheckConstraint(
            "mode IN ('live', 'shadow')",
            name="ck_tool_invocations_mode",
        ),
        CheckConstraint(
            "decision IN ("
            "'allow', 'deny', 'stubbed', 'pending_approval', "
            "'circuit_open', 'replay_cached', 'upstream_error'"
            ")",
            name="ck_tool_invocations_decision",
        ),
        Index(
            "idx_invocations_run_step",
            "run_id",
            "mode",
            "step_index",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    run_id: Mapped[str] = mapped_column(Text, nullable=False)
    step_index: Mapped[int] = mapped_column(Integer, nullable=False)
    mode: Mapped[str] = mapped_column(Text, nullable=False)
    tool_name: Mapped[str] = mapped_column(Text, nullable=False)
    idempotency_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    args_sha256: Mapped[str | None] = mapped_column(Text, nullable=True)
    args_redacted: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    decision: Mapped[str] = mapped_column(Text, nullable=False)
    deny_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    upstream_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_payload: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    gateway_overhead_ms: Mapped[float] = mapped_column(Double, nullable=False)
    upstream_latency_ms: Mapped[float | None] = mapped_column(Double, nullable=True)
    cost_micros: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class IdempotencyRecord(Base):
    """Claim-first PostgreSQL idempotency state for live write/admin executions."""

    __tablename__ = "idempotency_records"
    __table_args__ = (
        CheckConstraint(
            "status IN ('in_progress', 'completed')",
            name="ck_idempotency_records_status",
        ),
        UniqueConstraint(
            "tenant_id",
            "idempotency_key",
            name="uq_idempotency_tenant_key",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(Text, nullable=False)
    tool_name: Mapped[str] = mapped_column(Text, nullable=False)
    args_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    claim_token: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    upstream_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_payload: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    locked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class ShadowDiff(Base):
    """Comparison summary between a live agent run and a shadow canary run."""

    __tablename__ = "shadow_diffs"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    live_run_id: Mapped[str] = mapped_column(Text, nullable=False)
    shadow_run_id: Mapped[str] = mapped_column(Text, nullable=False)
    candidate_version: Mapped[str] = mapped_column(Text, nullable=False)
    tool_sequence_match: Mapped[bool] = mapped_column(Boolean, nullable=False)
    diff_summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    live_cost_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    shadow_cost_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    live_latency_ms: Mapped[float] = mapped_column(Double, nullable=False)
    shadow_latency_ms: Mapped[float] = mapped_column(Double, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
