"""Add idempotency_records and update tool_invocations for append-only audit log.

Revision ID: 0002_idempotency_and_audit
Revises: 0001_initial_schema
Create Date: 2026-12-05

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0002_idempotency_and_audit"
down_revision: str | Sequence[str] | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create idempotency_records and update tool_invocations constraints/columns."""
    op.drop_index("uq_live_idempotency", table_name="tool_invocations")
    op.add_column("tool_invocations", sa.Column("args_sha256", sa.Text(), nullable=True))
    op.drop_constraint("ck_tool_invocations_decision", "tool_invocations", type_="check")
    op.create_check_constraint(
        "ck_tool_invocations_decision",
        "tool_invocations",
        "decision IN ('allow', 'deny', 'stubbed', 'pending_approval', "
        "'circuit_open', 'replay_cached')",
    )

    op.create_table(
        "idempotency_records",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("idempotency_key", sa.Text(), nullable=False),
        sa.Column("tool_name", sa.Text(), nullable=False),
        sa.Column("args_sha256", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("claim_token", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("upstream_status", sa.Integer(), nullable=True),
        sa.Column("response_payload", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "locked_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('in_progress', 'completed')",
            name="ck_idempotency_records_status",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "idempotency_key", name="uq_idempotency_tenant_key"),
    )


def downgrade() -> None:
    """Revert idempotency_records and restore initial tool_invocations constraints."""
    op.drop_table("idempotency_records")
    op.drop_constraint("ck_tool_invocations_decision", "tool_invocations", type_="check")
    op.create_check_constraint(
        "ck_tool_invocations_decision",
        "tool_invocations",
        "decision IN ('allow', 'deny', 'stubbed', 'pending_approval', 'circuit_open')",
    )
    op.drop_column("tool_invocations", "args_sha256")
    op.create_index(
        "uq_live_idempotency",
        "tool_invocations",
        ["tenant_id", "idempotency_key"],
        unique=True,
        postgresql_where=sa.text("idempotency_key IS NOT NULL AND mode = 'live'"),
    )
