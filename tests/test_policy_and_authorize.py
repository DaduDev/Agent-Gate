"""Real Postgres + Redis integration tests for Policy Engine, PII redaction, SSRF, /authorize."""

import json
from typing import Any

import httpx
from httpx import ASGITransport, AsyncClient
from redis.asyncio import Redis
from sqlalchemy import delete, select

from agent_gate.config import Settings
from agent_gate.core.circuit_breaker import build_budget_key
from agent_gate.core.redactor import REDACTED
from agent_gate.db.models import IdempotencyRecord, ToolInvocation, ToolPolicy
from agent_gate.main import create_app


async def _cleanup_tenant_data(app: Any, redis_client: Redis, tenant_id: str) -> None:
    """Remove Postgres and Redis rows created for a test tenant."""
    async with app.state.sessionmaker() as session, session.begin():
        await session.execute(delete(ToolInvocation).where(ToolInvocation.tenant_id == tenant_id))
        await session.execute(
            delete(IdempotencyRecord).where(IdempotencyRecord.tenant_id == tenant_id)
        )
        await session.execute(delete(ToolPolicy).where(ToolPolicy.tenant_id == tenant_id))

    keys = [k async for k in redis_client.scan_iter(f"ag:{{{tenant_id}}}:*")]
    if keys:
        await redis_client.delete(*keys)


async def test_policy_enforcement_and_kill_switch(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """Verify unregistered denial, role check, schema validation, policy budget, kill switch."""
    tenant_id = f"tenant-pol-{unique_id}"
    run_id = f"run-pol-{unique_id}"
    tool_name = "transfer_funds"
    app = create_app(settings)

    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
    ):
        try:
            # 1. Unregistered tool denied by default.
            unreg = await client.post(
                "/v1/tools/authorize",
                json={
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "step_index": 0,
                    "tool_name": tool_name,
                    "caller_role": "admin",
                    "args": {"amount": 100},
                    "mode": "live",
                    "idempotency_key": "k-1",
                },
            )
            assert unreg.status_code == 403
            assert unreg.json()["decision"] == "deny"
            assert unreg.json()["deny_reason"] == "POLICY_NOT_FOUND"

            # 2. Upsert write policy with JSON schema and policy-controlled max_budget_micros.
            put_resp = await client.put(
                f"/v1/policies/{tenant_id}/{tool_name}",
                json={
                    "access_level": "write",
                    "enabled": True,
                    "require_approval": False,
                    "max_calls_per_run": 5,
                    "max_budget_micros": 150_000,
                    "param_schema": {
                        "type": "object",
                        "properties": {
                            "amount": {"type": "integer", "minimum": 1},
                            "account": {"type": "string"},
                        },
                        "required": ["amount", "account"],
                        "additionalProperties": False,
                    },
                },
            )
            assert put_resp.status_code == 200
            assert put_resp.json()["access_level"] == "write"
            assert put_resp.json()["max_budget_micros"] == 150_000

            # 3. Insufficient privilege: read caller blocked from write tool.
            priv_resp = await client.post(
                "/v1/tools/authorize",
                json={
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "step_index": 1,
                    "tool_name": tool_name,
                    "caller_role": "read",
                    "args": {"amount": 10, "account": "acct-1"},
                    "mode": "live",
                    "idempotency_key": "k-2",
                },
            )
            assert priv_resp.status_code == 403
            assert priv_resp.json()["deny_reason"] == "INSUFFICIENT_PRIVILEGE"

            # 4. Invalid schema args rejected.
            bad_args = await client.post(
                "/v1/tools/authorize",
                json={
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "step_index": 2,
                    "tool_name": tool_name,
                    "caller_role": "write",
                    "args": {"amount": -5, "account": "acct-1"},
                    "mode": "live",
                    "idempotency_key": "k-3",
                },
            )
            assert bad_args.status_code == 422
            assert bad_args.json()["deny_reason"].startswith("INVALID_PARAMS")

            # 5. Live write without idempotency_key rejected.
            no_idem = await client.post(
                "/v1/tools/authorize",
                json={
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "step_index": 3,
                    "tool_name": tool_name,
                    "caller_role": "write",
                    "args": {"amount": 50, "account": "acct-1"},
                    "mode": "live",
                },
            )
            assert no_idem.status_code == 422
            assert no_idem.json()["deny_reason"] == "MISSING_IDEMPOTENCY_KEY"

            # 6. Valid live write authorized; second call exceeds policy's 150k budget cap.
            ok_resp = await client.post(
                "/v1/tools/authorize",
                json={
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "step_index": 4,
                    "tool_name": tool_name,
                    "caller_role": "write",
                    "args": {"amount": 50, "account": "acct-1"},
                    "mode": "live",
                    "idempotency_key": "k-4",
                    "estimated_cost_micros": 100_000,
                },
            )
            assert ok_resp.status_code == 200
            assert ok_resp.json()["decision"] == "allow"

            over_budget = await client.post(
                "/v1/tools/authorize",
                json={
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "step_index": 5,
                    "tool_name": tool_name,
                    "caller_role": "write",
                    "args": {"amount": 51, "account": "acct-1"},
                    "mode": "live",
                    "idempotency_key": "k-5",
                    "estimated_cost_micros": 100_000,
                },
            )
            assert over_budget.status_code == 429
            assert over_budget.json()["decision"] == "circuit_open"
            assert over_budget.json()["deny_reason"] == "BUDGET_EXCEEDED"
            assert int(over_budget.headers["Retry-After"]) > 0

            # 7. Kill switch (enabled=False) blocks immediately.
            kill_put = await client.put(
                f"/v1/policies/{tenant_id}/{tool_name}",
                json={
                    "access_level": "write",
                    "enabled": False,
                    "require_approval": False,
                    "max_calls_per_run": 5,
                    "param_schema": {},
                },
            )
            assert kill_put.status_code == 200

            killed = await client.post(
                "/v1/tools/authorize",
                json={
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "step_index": 6,
                    "tool_name": tool_name,
                    "caller_role": "admin",
                    "args": {"amount": 50, "account": "acct-1"},
                    "mode": "live",
                    "idempotency_key": "k-6",
                },
            )
            assert killed.status_code == 403
            assert killed.json()["deny_reason"] == "TOOL_DISABLED"
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_id)


async def test_pii_redaction_in_audit_log(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """PII and secrets are redacted before storing args_redacted in Postgres."""
    tenant_id = f"tenant-pii-{unique_id}"
    run_id = f"run-pii-{unique_id}"
    tool_name = "send_webhook"
    raw_email = "alice.secret@example.com"
    raw_api_key = "sk-live-secret998877"
    raw_bearer = "Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload.sig"

    app = create_app(settings)

    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
    ):
        try:
            await client.put(
                f"/v1/policies/{tenant_id}/{tool_name}",
                json={
                    "access_level": "read",
                    "enabled": True,
                    "param_schema": {
                        "type": "object",
                        "properties": {
                            "email": {"type": "string", "format": "email"},
                            "api_key": {"type": "string", "minLength": 5},
                            "header": {"type": "string"},
                        },
                        "required": ["email", "api_key", "header"],
                    },
                },
            )

            resp = await client.post(
                "/v1/tools/authorize",
                json={
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "step_index": 0,
                    "tool_name": tool_name,
                    "caller_role": "read",
                    "args": {
                        "email": raw_email,
                        "api_key": raw_api_key,
                        "header": raw_bearer,
                        "nested": {"note": f"Reach {raw_email}"},
                    },
                    "mode": "live",
                },
            )
            assert resp.status_code == 200
            assert resp.json()["decision"] == "allow"

            async with app.state.sessionmaker() as session:
                stmt = select(ToolInvocation).where(
                    ToolInvocation.tenant_id == tenant_id,
                    ToolInvocation.run_id == run_id,
                )
                row = (await session.execute(stmt)).scalar_one()

            serialized = json.dumps(row.args_redacted)
            assert raw_email not in serialized
            assert raw_api_key not in serialized
            assert raw_bearer not in serialized
            assert "eyJhbGciOiJIUzI1NiJ9" not in serialized
            assert row.args_redacted["email"] == REDACTED
            assert row.args_redacted["api_key"] == REDACTED
            assert row.args_redacted["header"] == REDACTED
            assert row.args_redacted["nested"]["note"] == f"Reach {REDACTED}"
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_id)


async def test_shadow_mode_stubs_writes(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """Shadow mode on a write tool returns stubbed decision and never calls downstream."""
    tenant_id = f"tenant-shad-{unique_id}"
    run_id = f"run-shad-{unique_id}"
    tool_name = "create_invoice"
    downstream_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal downstream_calls
        downstream_calls += 1
        return httpx.Response(200, json={"invoice_id": "inv_1"})

    test_settings = settings.model_copy(update={"allow_private_downstream_urls": True})
    app = create_app(test_settings)

    async with app.router.lifespan_context(app):
        await app.state.http_client.aclose()
        app.state.http_client = httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            follow_redirects=False,
        )

        try:
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://test",
            ) as client:
                await client.put(
                    f"/v1/policies/{tenant_id}/{tool_name}",
                    json={"access_level": "write", "enabled": True},
                )

                resp = await client.post(
                    "/v1/tools/execute",
                    json={
                        "tenant_id": tenant_id,
                        "run_id": run_id,
                        "step_index": 0,
                        "tool_name": tool_name,
                        "caller_role": "write",
                        "args": {"amount": 2500},
                        "mode": "shadow",
                        "downstream_url": "http://mock-tool.local/invoice",
                        "estimated_cost_micros": 50_000,
                    },
                )

            assert resp.status_code == 200
            body = resp.json()
            assert body["decision"] == "stubbed"
            assert body["response_payload"] == {
                "stubbed": True,
                "tool_name": tool_name,
                "would_execute": True,
            }
            assert downstream_calls == 0
            assert await redis_client.get(build_budget_key(tenant_id)) is None
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_id)


async def test_ssrf_blocks_metadata_and_loopback_ip(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """Link-local metadata and loopback downstream URLs are rejected with 403 SSRF_BLOCKED."""
    tenant_id = f"tenant-ssrf-{unique_id}"
    run_id = f"run-ssrf-{unique_id}"
    tool_name = "fetch_url"

    strict_settings = settings.model_copy(update={"allow_private_downstream_urls": False})
    app = create_app(strict_settings)

    async with app.router.lifespan_context(app):
        assert app.state.http_client.follow_redirects is False

        try:
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://test",
            ) as client:
                await client.put(
                    f"/v1/policies/{tenant_id}/{tool_name}",
                    json={"access_level": "write", "enabled": True},
                )

                for idx, bad_url in enumerate(
                    [
                        "http://169.254.169.254/latest/meta-data/",
                        "http://127.0.0.1:6379",
                    ]
                ):
                    resp = await client.post(
                        "/v1/tools/execute",
                        json={
                            "tenant_id": tenant_id,
                            "run_id": run_id,
                            "step_index": idx,
                            "tool_name": tool_name,
                            "caller_role": "write",
                            "args": {"url": bad_url},
                            "mode": "live",
                            "idempotency_key": f"ssrf-{unique_id}-{idx}",
                            "estimated_cost_micros": 10_000,
                            "downstream_url": bad_url,
                        },
                    )
                    assert resp.status_code == 403
                    assert resp.json()["decision"] == "deny"
                    assert resp.json()["deny_reason"] == "SSRF_BLOCKED"

                # Neither idempotency nor Redis budget was touched.
                assert await redis_client.get(build_budget_key(tenant_id)) is None
                async with app.state.sessionmaker() as session:
                    idem_rows = (
                        (
                            await session.execute(
                                select(IdempotencyRecord).where(
                                    IdempotencyRecord.tenant_id == tenant_id
                                )
                            )
                        )
                        .scalars()
                        .all()
                    )
                    assert idem_rows == []
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_id)


async def test_policy_cache_invalidated_immediately_on_kill_switch(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """PUT /v1/policies invalidates PolicyCache immediately so kill switch has zero lag."""
    tenant_id = f"tenant-pcache-{unique_id}"
    run_id = f"run-pcache-{unique_id}"
    tool_name = "read_metrics"

    cached_settings = settings.model_copy(update={"policy_cache_ttl_seconds": 60.0})
    app = create_app(cached_settings)

    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
    ):
        try:
            await client.put(
                f"/v1/policies/{tenant_id}/{tool_name}",
                json={"access_level": "read", "enabled": True, "max_calls_per_run": 10},
            )

            # Warm the cache with an allowed request.
            first = await client.post(
                "/v1/tools/authorize",
                json={
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "step_index": 0,
                    "tool_name": tool_name,
                    "caller_role": "read",
                    "args": {"q": "warm"},
                    "mode": "live",
                },
            )
            assert first.status_code == 200
            assert first.json()["decision"] == "allow"

            # Toggle kill switch -> cache must invalidate immediately (no 60s stale window).
            await client.put(
                f"/v1/policies/{tenant_id}/{tool_name}",
                json={"access_level": "read", "enabled": False, "max_calls_per_run": 10},
            )

            blocked = await client.post(
                "/v1/tools/authorize",
                json={
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "step_index": 1,
                    "tool_name": tool_name,
                    "caller_role": "read",
                    "args": {"q": "after-kill"},
                    "mode": "live",
                },
            )
            assert blocked.status_code == 403
            assert blocked.json()["decision"] == "deny"
            assert blocked.json()["deny_reason"] == "TOOL_DISABLED"
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_id)
