"""Initial schema: tool_policies, tool_invocations, shadow_diffs.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-03

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0001_initial_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create tool_policies, tool_invocations, and shadow_diffs tables."""
    op.create_table(
        "tool_policies",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("tool_name", sa.Text(), nullable=False),
        sa.Column("access_level", sa.Text(), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column(
            "require_approval",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column(
            "max_calls_per_run",
            sa.Integer(),
            server_default=sa.text("5"),
            nullable=False,
        ),
        sa.Column(
            "param_schema",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "access_level IN ('read', 'write', 'admin')",
            name="ck_tool_policies_access_level",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "tool_name", name="uq_tool_policies_tenant_tool"),
    )

    op.create_table(
        "tool_invocations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("run_id", sa.Text(), nullable=False),
        sa.Column("step_index", sa.Integer(), nullable=False),
        sa.Column("mode", sa.Text(), nullable=False),
        sa.Column("tool_name", sa.Text(), nullable=False),
        sa.Column("idempotency_key", sa.Text(), nullable=True),
        sa.Column("args_redacted", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("decision", sa.Text(), nullable=False),
        sa.Column("deny_reason", sa.Text(), nullable=True),
        sa.Column("upstream_status", sa.Integer(), nullable=True),
        sa.Column("response_payload", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("gateway_overhead_ms", sa.Double(), nullable=False),
        sa.Column("upstream_latency_ms", sa.Double(), nullable=True),
        sa.Column(
            "cost_micros",
            sa.BigInteger(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "mode IN ('live', 'shadow')",
            name="ck_tool_invocations_mode",
        ),
        sa.CheckConstraint(
            "decision IN ('allow', 'deny', 'stubbed', 'pending_approval', 'circuit_open')",
            name="ck_tool_invocations_decision",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "idx_invocations_run_step",
        "tool_invocations",
        ["run_id", "mode", "step_index"],
        unique=False,
    )
    op.create_index(
        "uq_live_idempotency",
        "tool_invocations",
        ["tenant_id", "idempotency_key"],
        unique=True,
        postgresql_where=sa.text("idempotency_key IS NOT NULL AND mode = 'live'"),
    )

    op.create_table(
        "shadow_diffs",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("live_run_id", sa.Text(), nullable=False),
        sa.Column("shadow_run_id", sa.Text(), nullable=False),
        sa.Column("candidate_version", sa.Text(), nullable=False),
        sa.Column("tool_sequence_match", sa.Boolean(), nullable=False),
        sa.Column("diff_summary", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("live_cost_micros", sa.BigInteger(), nullable=False),
        sa.Column("shadow_cost_micros", sa.BigInteger(), nullable=False),
        sa.Column("live_latency_ms", sa.Double(), nullable=False),
        sa.Column("shadow_latency_ms", sa.Double(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    """Drop shadow_diffs, tool_invocations, and tool_policies tables."""
    op.drop_table("shadow_diffs")
    op.drop_index("uq_live_idempotency", table_name="tool_invocations")
    op.drop_index("idx_invocations_run_step", table_name="tool_invocations")
    op.drop_table("tool_invocations")
    op.drop_table("tool_policies")
