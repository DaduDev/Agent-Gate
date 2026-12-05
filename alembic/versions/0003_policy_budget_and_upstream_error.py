"""Add tool_policies.max_budget_micros and upstream_error audit decision.

Revision ID: 0003_policy_budget_and_upstream_error
Revises: 0002_idempotency_and_audit
Create Date: 2026-12-05

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0003_policy_budget_and_err"
down_revision: str | Sequence[str] | None = "0002_idempotency_and_audit"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add max_budget_micros to tool_policies and upstream_error to tool_invocations."""
    op.add_column(
        "tool_policies",
        sa.Column("max_budget_micros", sa.BigInteger(), nullable=True),
    )
    op.drop_constraint("ck_tool_invocations_decision", "tool_invocations", type_="check")
    op.create_check_constraint(
        "ck_tool_invocations_decision",
        "tool_invocations",
        "decision IN ('allow', 'deny', 'stubbed', 'pending_approval', "
        "'circuit_open', 'replay_cached', 'upstream_error')",
    )


def downgrade() -> None:
    """Remove max_budget_micros and upstream_error decision value."""
    op.drop_constraint("ck_tool_invocations_decision", "tool_invocations", type_="check")
    op.create_check_constraint(
        "ck_tool_invocations_decision",
        "tool_invocations",
        "decision IN ('allow', 'deny', 'stubbed', 'pending_approval', "
        "'circuit_open', 'replay_cached')",
    )
    op.drop_column("tool_policies", "max_budget_micros")
