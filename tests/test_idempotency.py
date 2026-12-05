"""Real Postgres + Redis concurrency and idempotency integration tests."""

import asyncio
from datetime import timedelta
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from redis.asyncio import Redis
from redis.exceptions import ResponseError
from sqlalchemy import delete, func, select, update

from agent_gate.config import Settings
from agent_gate.core.circuit_breaker import (
    build_budget_key,
    build_loop_key,
    canonicalize_args_sha256,
)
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


async def test_idempotent_replay_does_not_charge_redis(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """Replaying a completed write returns replay_cached without charging Redis again."""
    tenant_id = f"tenant-replay-{unique_id}"
    run_id = f"run-replay-{unique_id}"
    tool_name = "charge_customer"
    args = {"customer_id": "cus_1", "amount": 1000}
    idem_key = f"idem-{unique_id}"
    downstream_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal downstream_calls
        downstream_calls += 1
        assert request.headers["Idempotency-Key"] == idem_key
        return httpx.Response(201, json={"charge_id": "ch_123", "status": "succeeded"})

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
                    json={
                        "access_level": "write",
                        "enabled": True,
                        "max_calls_per_run": 5,
                        "max_budget_micros": 500_000,
                    },
                )

                payload = {
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "step_index": 0,
                    "tool_name": tool_name,
                    "caller_role": "write",
                    "args": args,
                    "mode": "live",
                    "idempotency_key": idem_key,
                    "estimated_cost_micros": 100_000,
                    "downstream_url": "http://mock-tool.local/charge",
                }

                first = await client.post("/v1/tools/execute", json=payload)
                second = await client.post("/v1/tools/execute", json=payload)

            assert first.status_code == 200
            assert first.json()["decision"] == "allow"
            assert first.json()["upstream_status"] == 201
            assert first.json()["response_payload"] == {
                "charge_id": "ch_123",
                "status": "succeeded",
            }

            assert second.status_code == 200
            assert second.json()["decision"] == "replay_cached"
            assert second.json()["upstream_status"] == 201
            assert second.json()["response_payload"] == {
                "charge_id": "ch_123",
                "status": "succeeded",
            }
            assert downstream_calls == 1

            budget_val = await redis_client.get(build_budget_key(tenant_id))
            assert budget_val is not None
            assert int(budget_val) == 100_000

            loop_key = build_loop_key(tenant_id, run_id, tool_name, canonicalize_args_sha256(args))
            loop_val = await redis_client.get(loop_key)
            assert loop_val is not None
            assert int(loop_val) == 1
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_id)


async def test_concurrent_write_idempotency_race(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """10 concurrent calls with same idempotency_key invoke downstream exactly once."""
    tenant_id = f"tenant-conc-{unique_id}"
    run_id = f"run-conc-{unique_id}"
    tool_name = "wire_transfer"
    args = {"to": "acct_99", "amount": 5000}
    idem_key = f"idem-conc-{unique_id}"
    downstream_calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal downstream_calls
        downstream_calls += 1
        await asyncio.sleep(0.15)
        return httpx.Response(200, json={"tx_id": "tx_only_once"})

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
                    json={
                        "access_level": "write",
                        "enabled": True,
                        "max_calls_per_run": 20,
                        "max_budget_micros": 1_000_000,
                    },
                )

                payload = {
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "step_index": 0,
                    "tool_name": tool_name,
                    "caller_role": "write",
                    "args": args,
                    "mode": "live",
                    "idempotency_key": idem_key,
                    "estimated_cost_micros": 50_000,
                    "downstream_url": "http://mock-tool.local/wire",
                }

                responses = await asyncio.gather(
                    *[client.post("/v1/tools/execute", json=payload) for _ in range(10)]
                )

                winners = [r for r in responses if r.status_code == 200]
                in_flight = [r for r in responses if r.status_code == 409]

                assert len(winners) == 1
                assert winners[0].json()["decision"] == "allow"
                assert winners[0].json()["response_payload"] == {"tx_id": "tx_only_once"}
                assert len(in_flight) == 9
                assert all(
                    r.json()["deny_reason"] == "IDEMPOTENCY_IN_PROGRESS"
                    and r.headers["Retry-After"] == "1"
                    for r in in_flight
                )
                assert downstream_calls == 1

                # Subsequent retry after completion returns replay_cached with original payload.
                replay = await client.post("/v1/tools/execute", json=payload)
                assert replay.status_code == 200
                assert replay.json()["decision"] == "replay_cached"
                assert replay.json()["response_payload"] == {"tx_id": "tx_only_once"}
                assert downstream_calls == 1
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_id)


async def test_idempotency_key_reuse_mismatch_rejected(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """Reusing a completed idempotency_key with different args fails with HTTP 422."""
    tenant_id = f"tenant-mismatch-{unique_id}"
    run_id = f"run-mismatch-{unique_id}"
    tool_name = "create_order"
    idem_key = f"idem-mis-{unique_id}"
    downstream_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal downstream_calls
        downstream_calls += 1
        return httpx.Response(200, json={"order_id": "ord_1"})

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

                ok_resp = await client.post(
                    "/v1/tools/execute",
                    json={
                        "tenant_id": tenant_id,
                        "run_id": run_id,
                        "step_index": 0,
                        "tool_name": tool_name,
                        "caller_role": "write",
                        "args": {"sku": "item-a", "qty": 1},
                        "mode": "live",
                        "idempotency_key": idem_key,
                        "downstream_url": "http://mock-tool.local/orders",
                    },
                )
                assert ok_resp.status_code == 200

                mismatch = await client.post(
                    "/v1/tools/execute",
                    json={
                        "tenant_id": tenant_id,
                        "run_id": run_id,
                        "step_index": 1,
                        "tool_name": tool_name,
                        "caller_role": "write",
                        "args": {"sku": "item-b", "qty": 2},
                        "mode": "live",
                        "idempotency_key": idem_key,
                        "downstream_url": "http://mock-tool.local/orders",
                    },
                )

            assert mismatch.status_code == 422
            assert mismatch.json()["decision"] == "deny"
            assert mismatch.json()["deny_reason"] == "KEY_REUSE_MISMATCH"
            assert downstream_calls == 1
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_id)


async def test_circuit_breaker_rejection_releases_idempotency_claim(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """Budget rejection releases the claim so retrying after raising policy budget succeeds."""
    tenant_id = f"tenant-rel-{unique_id}"
    run_id = f"run-rel-{unique_id}"
    tool_name = "publish_report"
    idem_key = f"idem-rel-{unique_id}"
    downstream_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal downstream_calls
        downstream_calls += 1
        return httpx.Response(200, json={"published": True})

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
                    json={
                        "access_level": "write",
                        "enabled": True,
                        "max_budget_micros": 100_000,
                    },
                )

                base_payload = {
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "step_index": 0,
                    "tool_name": tool_name,
                    "caller_role": "write",
                    "args": {"report_id": "rep-1"},
                    "mode": "live",
                    "idempotency_key": idem_key,
                    "estimated_cost_micros": 200_000,
                    "downstream_url": "http://mock-tool.local/publish",
                }

                # First attempt exceeds policy budget -> 429 and claim must be released.
                rejected = await client.post("/v1/tools/execute", json=base_payload)
                assert rejected.status_code == 429
                assert rejected.json()["decision"] == "circuit_open"
                assert rejected.json()["deny_reason"] == "BUDGET_EXCEEDED"
                assert downstream_calls == 0

                async with app.state.sessionmaker() as session:
                    rec = (
                        await session.execute(
                            select(IdempotencyRecord).where(
                                IdempotencyRecord.tenant_id == tenant_id,
                                IdempotencyRecord.idempotency_key == idem_key,
                            )
                        )
                    ).scalar_one_or_none()
                    assert rec is None

                # Raise policy budget and retry same idempotency_key -> succeeds cleanly.
                await client.put(
                    f"/v1/policies/{tenant_id}/{tool_name}",
                    json={
                        "access_level": "write",
                        "enabled": True,
                        "max_budget_micros": 500_000,
                    },
                )
                succeeded = await client.post("/v1/tools/execute", json=base_payload)
                assert succeeded.status_code == 200
                assert succeeded.json()["decision"] == "allow"
                assert succeeded.json()["response_payload"] == {"published": True}
                assert downstream_calls == 1
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_id)


async def test_stale_lease_takeover(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """An expired in_progress claim can be atomically taken over by a new caller."""
    tenant_id = f"tenant-stale-{unique_id}"
    run_id = f"run-stale-{unique_id}"
    tool_name = "sync_ledger"
    args = {"ledger_id": "led_1"}
    idem_key = f"idem-stale-{unique_id}"
    downstream_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal downstream_calls
        downstream_calls += 1
        return httpx.Response(200, json={"synced": True})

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

                # Seed a stale in_progress claim older than the 120s lease TTL.
                stale_claim = await app.state.idempotency_store.acquire_claim(
                    tenant_id=tenant_id,
                    idempotency_key=idem_key,
                    tool_name=tool_name,
                    args_sha256=canonicalize_args_sha256(args),
                )
                assert stale_claim.claim_token is not None

                async with app.state.sessionmaker() as session, session.begin():
                    await session.execute(
                        update(IdempotencyRecord)
                        .where(
                            IdempotencyRecord.tenant_id == tenant_id,
                            IdempotencyRecord.idempotency_key == idem_key,
                        )
                        .values(locked_at=func.now() - timedelta(seconds=300))
                    )

                # New execution takes over the stale lease and succeeds.
                resp = await client.post(
                    "/v1/tools/execute",
                    json={
                        "tenant_id": tenant_id,
                        "run_id": run_id,
                        "step_index": 0,
                        "tool_name": tool_name,
                        "caller_role": "write",
                        "args": args,
                        "mode": "live",
                        "idempotency_key": idem_key,
                        "downstream_url": "http://mock-tool.local/sync",
                    },
                )
                assert resp.status_code == 200
                assert resp.json()["decision"] == "allow"
                assert resp.json()["response_payload"] == {"synced": True}
                assert downstream_calls == 1

                # Old worker's stale claim_token must fail to overwrite or release.
                old_completed = await app.state.idempotency_store.complete_claim(
                    tenant_id=tenant_id,
                    idempotency_key=idem_key,
                    claim_token=stale_claim.claim_token,
                    upstream_status=500,
                    response_payload={"stale": True},
                )
                assert old_completed is False
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_id)


async def test_upstream_503_releases_claim_and_allows_retry(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """Upstream 503 returns 502 upstream_error, releases claim, and allows clean retry."""
    tenant_id = f"tenant-503-{unique_id}"
    run_id = f"run-503-{unique_id}"
    tool_name = "notify_webhook"
    idem_key = f"idem-503-{unique_id}"
    downstream_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal downstream_calls
        downstream_calls += 1
        if downstream_calls == 1:
            return httpx.Response(503, json={"error": "temporarily unavailable"})
        return httpx.Response(200, json={"delivered": True})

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

                payload = {
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "step_index": 0,
                    "tool_name": tool_name,
                    "caller_role": "write",
                    "args": {"event": "order.created"},
                    "mode": "live",
                    "idempotency_key": idem_key,
                    "downstream_url": "http://mock-tool.local/webhook",
                }

                first = await client.post("/v1/tools/execute", json=payload)
                assert first.status_code == 502
                assert first.json()["decision"] == "upstream_error"
                assert first.json()["upstream_status"] == 503

                # Claim was released rather than cached as completed.
                async with app.state.sessionmaker() as session:
                    rec = (
                        await session.execute(
                            select(IdempotencyRecord).where(
                                IdempotencyRecord.tenant_id == tenant_id,
                                IdempotencyRecord.idempotency_key == idem_key,
                            )
                        )
                    ).scalar_one_or_none()
                    assert rec is None

                second = await client.post("/v1/tools/execute", json=payload)
                assert second.status_code == 200
                assert second.json()["decision"] == "allow"
                assert second.json()["response_payload"] == {"delivered": True}

                third = await client.post("/v1/tools/execute", json=payload)
                assert third.status_code == 200
                assert third.json()["decision"] == "replay_cached"
                assert third.json()["response_payload"] == {"delivered": True}
                assert downstream_calls == 2
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_id)


async def test_breaker_exception_releases_idempotency_claim(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """Unexpected ResponseError from Redis after claiming deletes the idempotency record."""
    tenant_id = f"tenant-exc-{unique_id}"
    run_id = f"run-exc-{unique_id}"
    tool_name = "create_ticket"
    idem_key = f"idem-exc-{unique_id}"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ticket_id": "tkt_1"})

    test_settings = settings.model_copy(update={"allow_private_downstream_urls": True})
    app = create_app(test_settings)

    async with app.router.lifespan_context(app):
        await app.state.http_client.aclose()
        app.state.http_client = httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            follow_redirects=False,
        )

        original_check = app.state.circuit_breaker.check_and_consume
        app.state.circuit_breaker.check_and_consume = AsyncMock(
            side_effect=ResponseError("ERR synthetic Lua failure")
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

                payload = {
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "step_index": 0,
                    "tool_name": tool_name,
                    "caller_role": "write",
                    "args": {"subject": "help"},
                    "mode": "live",
                    "idempotency_key": idem_key,
                    "downstream_url": "http://mock-tool.local/tickets",
                }

                with pytest.raises(ResponseError, match="ERR synthetic Lua failure"):
                    await client.post("/v1/tools/execute", json=payload)

                async with app.state.sessionmaker() as session:
                    rec = (
                        await session.execute(
                            select(IdempotencyRecord).where(
                                IdempotencyRecord.tenant_id == tenant_id,
                                IdempotencyRecord.idempotency_key == idem_key,
                            )
                        )
                    ).scalar_one_or_none()
                    assert rec is None

                # Restore breaker and verify the key is not wedged.
                app.state.circuit_breaker.check_and_consume = original_check
                recovered = await client.post("/v1/tools/execute", json=payload)
                assert recovered.status_code == 200
                assert recovered.json()["decision"] == "allow"
                assert recovered.json()["response_payload"] == {"ticket_id": "tkt_1"}
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_id)


async def test_response_pii_redacted_in_audit_but_preserved_in_replay(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """tool_invocations.response_payload is PII-redacted while live/replay responses stay intact."""
    tenant_id = f"tenant-resppii-{unique_id}"
    run_id = f"run-resppii-{unique_id}"
    tool_name = "provision_user"
    idem_key = f"idem-resppii-{unique_id}"
    returned_email = "bob.admin@example.com"
    returned_api_key = "sk-prod-userkey-123456"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "user_id": "usr_1",
                "email": returned_email,
                "api_key": returned_api_key,
            },
        )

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

                payload = {
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "step_index": 0,
                    "tool_name": tool_name,
                    "caller_role": "write",
                    "args": {"username": "bob"},
                    "mode": "live",
                    "idempotency_key": idem_key,
                    "downstream_url": "http://mock-tool.local/users",
                }

                live_resp = await client.post("/v1/tools/execute", json=payload)
                assert live_resp.status_code == 200
                assert live_resp.json()["decision"] == "allow"
                assert live_resp.json()["response_payload"] == {
                    "user_id": "usr_1",
                    "email": returned_email,
                    "api_key": returned_api_key,
                }

                replay_resp = await client.post("/v1/tools/execute", json=payload)
                assert replay_resp.status_code == 200
                assert replay_resp.json()["decision"] == "replay_cached"
                assert replay_resp.json()["response_payload"] == {
                    "user_id": "usr_1",
                    "email": returned_email,
                    "api_key": returned_api_key,
                }

                async with app.state.sessionmaker() as session:
                    audit_rows = (
                        (
                            await session.execute(
                                select(ToolInvocation)
                                .where(
                                    ToolInvocation.tenant_id == tenant_id,
                                    ToolInvocation.run_id == run_id,
                                )
                                .order_by(ToolInvocation.created_at.asc())
                            )
                        )
                        .scalars()
                        .all()
                    )
                    assert len(audit_rows) == 2
                    for row in audit_rows:
                        assert row.response_payload == {
                            "user_id": "usr_1",
                            "email": REDACTED,
                            "api_key": REDACTED,
                        }
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_id)
