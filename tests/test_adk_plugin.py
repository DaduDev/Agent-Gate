"""Tests for the thin duck-typed AgentGateADKHook without google-adk installed."""

from dataclasses import dataclass, field
from typing import Any

from httpx import ASGITransport, AsyncClient
from redis.asyncio import Redis
from sqlalchemy import delete

from agent_gate.config import Settings
from agent_gate.db.models import IdempotencyRecord, ToolInvocation, ToolPolicy
from agent_gate.main import create_app
from agent_gate.sdk.adk_plugin import AgentGateADKHook


@dataclass
class _FakeTool:
    name: str


@dataclass
class _FakeToolContext:
    state: dict[str, Any] = field(default_factory=dict)
    invocation_id: str = "inv-default"


async def _cleanup(app: Any, redis_client: Redis, tenant_id: str) -> None:
    """Clean up Postgres and Redis records for a test tenant."""
    async with app.state.sessionmaker() as session, session.begin():
        await session.execute(delete(ToolInvocation).where(ToolInvocation.tenant_id == tenant_id))
        await session.execute(
            delete(IdempotencyRecord).where(IdempotencyRecord.tenant_id == tenant_id)
        )
        await session.execute(delete(ToolPolicy).where(ToolPolicy.tenant_id == tenant_id))
    keys = [k async for k in redis_client.scan_iter(f"ag:{{{tenant_id}}}:*")]
    if keys:
        await redis_client.delete(*keys)


async def test_adk_hook_allow_deny_loop_and_shadow_stub(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """before_tool_callback returns None on allow and short-circuits on deny/429/stub."""
    tenant_id = f"tenant-adk-{unique_id}"
    app = create_app(settings)

    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
    ):
        try:
            # Register a read tool (max 2 identical calls) and a write tool.
            await client.put(
                f"/v1/policies/{tenant_id}/lookup_order",
                json={"access_level": "read", "enabled": True, "max_calls_per_run": 2},
            )
            await client.put(
                f"/v1/policies/{tenant_id}/refund_order",
                json={"access_level": "write", "enabled": True, "max_calls_per_run": 5},
            )

            hook = AgentGateADKHook(
                http_client=client,
                tenant_id=tenant_id,
                caller_role="read",
                mode="live",
            )

            ctx = _FakeToolContext(state={"run_id": f"adk-run-{unique_id}"})
            read_tool = _FakeTool(name="lookup_order")
            write_tool = _FakeTool(name="refund_order")

            # 1. Allowed read call -> returns None so ADK runs tool normally.
            assert await hook.before_tool_callback(read_tool, {"order_id": "ord_1"}, ctx) is None

            # 2. Second identical read call -> still allowed (max_calls_per_run=2).
            assert await hook.before_tool_callback(read_tool, {"order_id": "ord_1"}, ctx) is None

            # 3. Third identical read call -> loop-kill (429) short-circuits ADK.
            loop_halted = await hook.before_tool_callback(read_tool, {"order_id": "ord_1"}, ctx)
            assert loop_halted is not None
            assert loop_halted["decision"] == "circuit_open"
            assert loop_halted["deny_reason"] == "LOOP_DETECTED"
            assert loop_halted["status_code"] == 429

            # 4. Insufficient role on write tool -> deny (403) short-circuits ADK.
            denied = await hook.before_tool_callback(write_tool, {"order_id": "ord_1"}, ctx)
            assert denied is not None
            assert denied["decision"] == "deny"
            assert denied["deny_reason"] == "INSUFFICIENT_PRIVILEGE"
            assert denied["status_code"] == 403

            # 5. Shadow mode on write tool -> short-circuits with stubbed payload directly.
            shadow_ctx = _FakeToolContext(
                state={
                    "run_id": f"adk-shadow-{unique_id}",
                    "caller_role": "write",
                    "mode": "shadow",
                }
            )
            stubbed = await hook.before_tool_callback(
                write_tool,
                {"order_id": "ord_1"},
                shadow_ctx,
            )
            assert stubbed == {
                "stubbed": True,
                "tool_name": "refund_order",
                "would_execute": True,
            }
        finally:
            await _cleanup(app, redis_client, tenant_id)
