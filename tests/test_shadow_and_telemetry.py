"""Real Postgres + Redis integration tests for shadow canary, trajectory diffing, and OTel."""

import asyncio
import json
from typing import Any

import httpx
from httpx import ASGITransport, AsyncClient
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from redis.asyncio import Redis
from sqlalchemy import delete, select

from agent_gate.config import Settings
from agent_gate.core.circuit_breaker import build_budget_key
from agent_gate.db.models import IdempotencyRecord, ShadowDiff, ToolInvocation, ToolPolicy
from agent_gate.main import create_app


async def _cleanup_tenant_data(app: Any, redis_client: Redis, tenant_id: str) -> None:
    """Remove Postgres and Redis state created for a test tenant."""
    async with app.state.sessionmaker() as session, session.begin():
        await session.execute(delete(ShadowDiff).where(ShadowDiff.tenant_id == tenant_id))
        await session.execute(delete(ToolInvocation).where(ToolInvocation.tenant_id == tenant_id))
        await session.execute(
            delete(IdempotencyRecord).where(IdempotencyRecord.tenant_id == tenant_id)
        )
        await session.execute(delete(ToolPolicy).where(ToolPolicy.tenant_id == tenant_id))

    keys = [k async for k in redis_client.scan_iter(f"ag:{{{tenant_id}}}:*")]
    if keys:
        await redis_client.delete(*keys)


async def test_shadow_budget_isolated_from_live_budget(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """Exhausting shadow budget must not affect live production budget for the same tenant."""
    tenant_id = f"tenant-shb-{unique_id}"
    tool_name = "read_metrics"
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
                    "max_calls_per_run": 10,
                    "max_budget_micros": 100_000,
                },
            )

            # First shadow call fills the 100k shadow budget.
            shadow_ok = await client.post(
                "/v1/tools/authorize",
                json={
                    "tenant_id": tenant_id,
                    "run_id": f"shadow-run-1-{unique_id}",
                    "step_index": 0,
                    "tool_name": tool_name,
                    "caller_role": "read",
                    "args": {"metric": "cpu"},
                    "mode": "shadow",
                    "estimated_cost_micros": 100_000,
                },
            )
            assert shadow_ok.status_code == 200
            assert shadow_ok.json()["decision"] == "allow"

            # Second shadow call exceeds shadow budget.
            shadow_over = await client.post(
                "/v1/tools/authorize",
                json={
                    "tenant_id": tenant_id,
                    "run_id": f"shadow-run-2-{unique_id}",
                    "step_index": 0,
                    "tool_name": tool_name,
                    "caller_role": "read",
                    "args": {"metric": "mem"},
                    "mode": "shadow",
                    "estimated_cost_micros": 100_000,
                },
            )
            assert shadow_over.status_code == 429
            assert shadow_over.json()["deny_reason"] == "BUDGET_EXCEEDED"

            # Live request for the exact same tenant still has its full live budget untouched.
            live_ok = await client.post(
                "/v1/tools/authorize",
                json={
                    "tenant_id": tenant_id,
                    "run_id": f"live-run-1-{unique_id}",
                    "step_index": 0,
                    "tool_name": tool_name,
                    "caller_role": "read",
                    "args": {"metric": "cpu"},
                    "mode": "live",
                    "estimated_cost_micros": 100_000,
                },
            )
            assert live_ok.status_code == 200
            assert live_ok.json()["decision"] == "allow"

            assert (
                int(await redis_client.get(build_budget_key(tenant_id, mode="shadow"))) == 100_000
            )
            assert int(await redis_client.get(build_budget_key(tenant_id, mode="live"))) == 100_000
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_id)


async def test_shadow_canary_stubs_writes_and_computes_diff(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """Shadow canary runs reads live, stubs writes, and computes deterministic ShadowDiff."""
    tenant_id = f"tenant-canary-{unique_id}"
    live_run_id = f"live-run-{unique_id}"
    metrics_calls = 0
    mutate_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal metrics_calls, mutate_calls
        if request.url.path == "/metrics":
            metrics_calls += 1
            return httpx.Response(200, json={"cpu": 0.72})
        if request.url.path == "/mutate":
            mutate_calls += 1
            return httpx.Response(200, json={"applied": True})
        return httpx.Response(404, json={"error": "not found"})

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
                    f"/v1/policies/{tenant_id}/read_metrics",
                    json={"access_level": "read", "enabled": True, "max_calls_per_run": 10},
                )
                await client.put(
                    f"/v1/policies/{tenant_id}/apply_mutation",
                    json={"access_level": "write", "enabled": True, "max_calls_per_run": 10},
                )

                # Step 0 & 1 of live run.
                live_read = await client.post(
                    "/v1/tools/execute",
                    json={
                        "tenant_id": tenant_id,
                        "run_id": live_run_id,
                        "step_index": 0,
                        "tool_name": "read_metrics",
                        "caller_role": "write",
                        "args": {"window": "5m"},
                        "mode": "live",
                        "estimated_cost_micros": 10_000,
                        "downstream_url": "http://mock-tool.local/metrics",
                    },
                )
                assert live_read.status_code == 200

                live_write = await client.post(
                    "/v1/tools/execute",
                    json={
                        "tenant_id": tenant_id,
                        "run_id": live_run_id,
                        "step_index": 1,
                        "tool_name": "apply_mutation",
                        "caller_role": "write",
                        "args": {"action": "scale", "replicas": 3},
                        "mode": "live",
                        "idempotency_key": f"idem-mut-{unique_id}",
                        "estimated_cost_micros": 25_000,
                        "downstream_url": "http://mock-tool.local/mutate",
                    },
                )
                assert live_write.status_code == 200
                assert metrics_calls == 1
                assert mutate_calls == 1

                # Schedule shadow canary run with drifted args on step 0.
                sched = await client.post(
                    f"/v1/runs/{live_run_id}/shadow",
                    json={
                        "tenant_id": tenant_id,
                        "candidate_version": "v2.0.0-canary",
                        "steps": [
                            {
                                "tool_name": "read_metrics",
                                "caller_role": "write",
                                "args": {"window": "15m"},
                                "downstream_url": "http://mock-tool.local/metrics",
                                "estimated_cost_micros": 10_000,
                            },
                            {
                                "tool_name": "apply_mutation",
                                "caller_role": "write",
                                "args": {"action": "scale", "replicas": 3},
                                "downstream_url": "http://mock-tool.local/mutate",
                                "estimated_cost_micros": 25_000,
                            },
                        ],
                    },
                )
                assert sched.status_code == 202
                sched_body = sched.json()
                assert sched_body["status"] == "scheduled"
                shadow_run_id = sched_body["shadow_run_id"]

                # Poll GET /diff until background shadow run finishes and persists diff.
                diff_resp: httpx.Response | None = None
                for _ in range(100):
                    candidate = await client.get(
                        f"/v1/runs/{live_run_id}/diff",
                        params={"tenant_id": tenant_id, "shadow_run_id": shadow_run_id},
                    )
                    if candidate.status_code == 200:
                        diff_resp = candidate
                        break
                    await asyncio.sleep(0.01)

                assert diff_resp is not None, "Timed out waiting for ShadowDiff"
                diff_data = diff_resp.json()

                # read_metrics ran live in shadow mode; apply_mutation was stubbed (never called).
                assert metrics_calls == 2
                assert mutate_calls == 1

                assert diff_data["tool_sequence_match"] is True
                assert diff_data["candidate_version"] == "v2.0.0-canary"
                assert diff_data["live_cost_micros"] == 35_000
                assert diff_data["shadow_cost_micros"] == 10_000
                assert diff_data["cost_delta_micros"] == -25_000

                summary = diff_data["diff_summary"]
                assert summary["live_tool_sequence"] == ["read_metrics", "apply_mutation"]
                assert summary["shadow_tool_sequence"] == ["read_metrics", "apply_mutation"]
                assert summary["step_count_delta"] == 0
                assert len(summary["stubbed_writes"]) == 1
                assert summary["stubbed_writes"][0]["tool_name"] == "apply_mutation"
                assert summary["stubbed_writes"][0]["step_index"] == 1
                assert isinstance(summary["live_read_latency_ms"], float)
                assert isinstance(summary["shadow_read_latency_ms"], float)
                assert summary["read_only_latency_delta_ms"] == (
                    summary["shadow_read_latency_ms"] - summary["live_read_latency_ms"]
                )
                assert "read_only_latency_delta_ms" in summary["latency_delta_note"]

                # Expected write stub on step 1 must NOT pollute step_diffs; only step 0 drifted.
                assert len(summary["step_diffs"]) == 1
                step0_diff = summary["step_diffs"][0]
                assert step0_diff["step_index"] == 0
                assert "args_sha256" in step0_diff["changed_fields"]

                async with app.state.sessionmaker() as session:
                    persisted = (
                        await session.execute(
                            select(ShadowDiff).where(
                                ShadowDiff.tenant_id == tenant_id,
                                ShadowDiff.live_run_id == live_run_id,
                                ShadowDiff.shadow_run_id == shadow_run_id,
                            )
                        )
                    ).scalar_one_or_none()
                    assert persisted is not None
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_id)


async def test_diff_enforces_tenant_isolation(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """Tenant B requesting Tenant A's live_run_id shadow or diff receives 404."""
    tenant_a = f"tenant-iso-a-{unique_id}"
    tenant_b = f"tenant-iso-b-{unique_id}"
    live_run_id = f"live-iso-{unique_id}"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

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
                    f"/v1/policies/{tenant_a}/read_metrics",
                    json={"access_level": "read", "enabled": True},
                )
                await client.post(
                    "/v1/tools/execute",
                    json={
                        "tenant_id": tenant_a,
                        "run_id": live_run_id,
                        "step_index": 0,
                        "tool_name": "read_metrics",
                        "caller_role": "read",
                        "args": {"q": "ok"},
                        "mode": "live",
                        "downstream_url": "http://mock-tool.local/metrics",
                    },
                )

                sched = await client.post(
                    f"/v1/runs/{live_run_id}/shadow",
                    json={
                        "tenant_id": tenant_a,
                        "candidate_version": "v2",
                        "steps": [
                            {
                                "tool_name": "read_metrics",
                                "caller_role": "read",
                                "args": {"q": "ok"},
                                "downstream_url": "http://mock-tool.local/metrics",
                            }
                        ],
                    },
                )
                assert sched.status_code == 202
                shadow_run_id = sched.json()["shadow_run_id"]

                for _ in range(100):
                    ok_diff = await client.get(
                        f"/v1/runs/{live_run_id}/diff",
                        params={"tenant_id": tenant_a, "shadow_run_id": shadow_run_id},
                    )
                    if ok_diff.status_code == 200:
                        break
                    await asyncio.sleep(0.01)
                assert ok_diff.status_code == 200

                # Tenant B cannot read Tenant A's diff or schedule a shadow against Tenant A's run.
                cross_diff = await client.get(
                    f"/v1/runs/{live_run_id}/diff",
                    params={"tenant_id": tenant_b, "shadow_run_id": shadow_run_id},
                )
                assert cross_diff.status_code == 404

                cross_shadow = await client.post(
                    f"/v1/runs/{live_run_id}/shadow",
                    json={
                        "tenant_id": tenant_b,
                        "candidate_version": "v2",
                        "steps": [
                            {
                                "tool_name": "read_metrics",
                                "caller_role": "read",
                                "args": {"q": "ok"},
                                "downstream_url": "http://mock-tool.local/metrics",
                            }
                        ],
                    },
                )
                assert cross_shadow.status_code == 404
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_a)
            await _cleanup_tenant_data(app, redis_client, tenant_b)


async def test_otel_custom_spans_emitted(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """InMemorySpanExporter captures policy, breaker, and downstream spans without secrets."""
    tenant_id = f"tenant-otel-{unique_id}"
    run_id = f"run-otel-{unique_id}"
    tool_name = "send_event"
    raw_secret = "sk-secret-otel-999999"

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    test_settings = settings.model_copy(update={"allow_private_downstream_urls": True})
    app = create_app(test_settings)

    async with app.router.lifespan_context(app):
        await app.state.http_client.aclose()
        app.state.http_client = httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            follow_redirects=False,
        )
        app.state.tracer_provider = provider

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
                        "args": {"api_key": raw_secret, "event": "ping"},
                        "mode": "live",
                        "idempotency_key": f"idem-otel-{unique_id}",
                        "downstream_url": "http://mock-tool.local/events",
                    },
                )
                assert resp.status_code == 200

            spans = exporter.get_finished_spans()
            spans_by_name = {span.name: span for span in spans}

            for required_span in (
                "agent_gate.step_a_policy",
                "agent_gate.step_c_idempotency",
                "agent_gate.step_b_circuit_breaker",
                "agent_gate.downstream_http",
            ):
                assert required_span in spans_by_name
                attrs = dict(spans_by_name[required_span].attributes or {})
                assert attrs["tenant_id"] == tenant_id
                assert "decision" in attrs

            assert spans_by_name["agent_gate.step_a_policy"].attributes["decision"] == "allow"
            assert (
                spans_by_name["agent_gate.step_b_circuit_breaker"].attributes["decision"] == "allow"
            )
            assert spans_by_name["agent_gate.downstream_http"].attributes["decision"] == "allow"

            # Verify zero raw secret values leaked into any span attributes or names.
            serialized_spans = json.dumps(
                [{"name": s.name, "attrs": dict(s.attributes or {})} for s in spans]
            )
            assert raw_secret not in serialized_spans
        finally:
            provider.shutdown()
            await _cleanup_tenant_data(app, redis_client, tenant_id)


async def test_shadow_queue_full_returns_503(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """Exceeding shadow_max_pending_tasks returns HTTP 503 SHADOW_QUEUE_FULL + Retry-After."""
    tenant_id = f"tenant-qfull-{unique_id}"
    live_run_id = f"live-qfull-{unique_id}"
    gate = asyncio.Event()
    shadow_started = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("X-Phase") == "live":
            return httpx.Response(200, json={"ok": True})
        shadow_started.set()
        await gate.wait()
        return httpx.Response(200, json={"ok": True})

    test_settings = settings.model_copy(
        update={
            "allow_private_downstream_urls": True,
            "shadow_max_concurrency": 1,
            "shadow_max_pending_tasks": 1,
        }
    )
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
                    f"/v1/policies/{tenant_id}/read_metrics",
                    json={"access_level": "read", "enabled": True},
                )
                # Seed live run directly without blocking gate.
                app.state.http_client.headers["X-Phase"] = "live"
                live_resp = await client.post(
                    "/v1/tools/execute",
                    json={
                        "tenant_id": tenant_id,
                        "run_id": live_run_id,
                        "step_index": 0,
                        "tool_name": "read_metrics",
                        "caller_role": "read",
                        "args": {"q": "a"},
                        "mode": "live",
                        "downstream_url": "http://mock-tool.local/metrics",
                    },
                )
                assert live_resp.status_code == 200
                app.state.http_client.headers.pop("X-Phase", None)

                first_shadow = await client.post(
                    f"/v1/runs/{live_run_id}/shadow",
                    json={
                        "tenant_id": tenant_id,
                        "candidate_version": "v2",
                        "shadow_run_id": f"sh-1-{unique_id}",
                        "steps": [
                            {
                                "tool_name": "read_metrics",
                                "caller_role": "read",
                                "args": {"q": "b"},
                                "downstream_url": "http://mock-tool.local/metrics",
                            }
                        ],
                    },
                )
                assert first_shadow.status_code == 202
                await asyncio.wait_for(shadow_started.wait(), timeout=2.0)

                second_shadow = await client.post(
                    f"/v1/runs/{live_run_id}/shadow",
                    json={
                        "tenant_id": tenant_id,
                        "candidate_version": "v2",
                        "shadow_run_id": f"sh-2-{unique_id}",
                        "steps": [
                            {
                                "tool_name": "read_metrics",
                                "caller_role": "read",
                                "args": {"q": "c"},
                                "downstream_url": "http://mock-tool.local/metrics",
                            }
                        ],
                    },
                )
                assert second_shadow.status_code == 503
                assert second_shadow.json()["detail"] == "SHADOW_QUEUE_FULL"
                assert second_shadow.headers["Retry-After"] == "1"

                gate.set()
        finally:
            gate.set()
            await _cleanup_tenant_data(app, redis_client, tenant_id)


async def test_duplicate_shadow_run_id_and_inflight_diff_return_409(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """In-flight diff and duplicate shadow_run_id (in-flight & completed) return HTTP 409."""
    tenant_id = f"tenant-dup-{unique_id}"
    live_run_id = f"live-dup-{unique_id}"
    shadow_run_id = f"dup-shadow-{unique_id}"
    gate = asyncio.Event()
    shadow_started = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("X-Phase") == "live":
            return httpx.Response(200, json={"ok": True})
        shadow_started.set()
        await gate.wait()
        return httpx.Response(200, json={"ok": True})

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
                    f"/v1/policies/{tenant_id}/read_metrics",
                    json={"access_level": "read", "enabled": True},
                )
                app.state.http_client.headers["X-Phase"] = "live"
                live_resp = await client.post(
                    "/v1/tools/execute",
                    json={
                        "tenant_id": tenant_id,
                        "run_id": live_run_id,
                        "step_index": 0,
                        "tool_name": "read_metrics",
                        "caller_role": "read",
                        "args": {"q": "a"},
                        "mode": "live",
                        "downstream_url": "http://mock-tool.local/metrics",
                    },
                )
                assert live_resp.status_code == 200
                app.state.http_client.headers.pop("X-Phase", None)

                shadow_payload = {
                    "tenant_id": tenant_id,
                    "candidate_version": "v2",
                    "shadow_run_id": shadow_run_id,
                    "steps": [
                        {
                            "tool_name": "read_metrics",
                            "caller_role": "read",
                            "args": {"q": "a"},
                            "downstream_url": "http://mock-tool.local/metrics",
                        }
                    ],
                }
                first = await client.post(f"/v1/runs/{live_run_id}/shadow", json=shadow_payload)
                assert first.status_code == 202
                await asyncio.wait_for(shadow_started.wait(), timeout=2.0)

                # In-flight GET /diff must return 409 + Retry-After: 1.
                in_flight_diff = await client.get(
                    f"/v1/runs/{live_run_id}/diff",
                    params={"tenant_id": tenant_id, "shadow_run_id": shadow_run_id},
                )
                assert in_flight_diff.status_code == 409
                assert in_flight_diff.headers["Retry-After"] == "1"

                # Duplicate shadow_run_id while in flight must return 409.
                dup_in_flight = await client.post(
                    f"/v1/runs/{live_run_id}/shadow",
                    json=shadow_payload,
                )
                assert dup_in_flight.status_code == 409

                # Let first shadow run finish.
                gate.set()
                for _ in range(100):
                    done_diff = await client.get(
                        f"/v1/runs/{live_run_id}/diff",
                        params={"tenant_id": tenant_id, "shadow_run_id": shadow_run_id},
                    )
                    if done_diff.status_code == 200:
                        break
                    await asyncio.sleep(0.01)
                assert done_diff.status_code == 200

                # Duplicate shadow_run_id after completion must also return 409.
                dup_completed = await client.post(
                    f"/v1/runs/{live_run_id}/shadow",
                    json=shadow_payload,
                )
                assert dup_completed.status_code == 409
        finally:
            gate.set()
            await _cleanup_tenant_data(app, redis_client, tenant_id)


async def test_diff_ignores_replay_cached_retries(
    settings: Settings,
    redis_client: Redis,
    unique_id: str,
) -> None:
    """Idempotent replay_cached retries in live runs do not cause false trajectory diffs."""
    tenant_id = f"tenant-replaydiff-{unique_id}"
    live_run_id = f"live-replaydiff-{unique_id}"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/metrics":
            return httpx.Response(200, json={"cpu": 0.5})
        return httpx.Response(200, json={"applied": True})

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
                    f"/v1/policies/{tenant_id}/read_metrics",
                    json={"access_level": "read", "enabled": True},
                )
                await client.put(
                    f"/v1/policies/{tenant_id}/apply_mutation",
                    json={"access_level": "write", "enabled": True},
                )

                # Step 0: live read
                await client.post(
                    "/v1/tools/execute",
                    json={
                        "tenant_id": tenant_id,
                        "run_id": live_run_id,
                        "step_index": 0,
                        "tool_name": "read_metrics",
                        "caller_role": "write",
                        "args": {"window": "5m"},
                        "mode": "live",
                        "estimated_cost_micros": 10_000,
                        "downstream_url": "http://mock-tool.local/metrics",
                    },
                )

                # Step 1: live write + duplicate replay_cached retry with same idempotency_key
                write_payload = {
                    "tenant_id": tenant_id,
                    "run_id": live_run_id,
                    "step_index": 1,
                    "tool_name": "apply_mutation",
                    "caller_role": "write",
                    "args": {"action": "scale", "replicas": 3},
                    "mode": "live",
                    "idempotency_key": f"idem-rpd-{unique_id}",
                    "estimated_cost_micros": 25_000,
                    "downstream_url": "http://mock-tool.local/mutate",
                }
                w1 = await client.post("/v1/tools/execute", json=write_payload)
                w2 = await client.post("/v1/tools/execute", json=write_payload)
                assert w1.json()["decision"] == "allow"
                assert w2.json()["decision"] == "replay_cached"

                sched = await client.post(
                    f"/v1/runs/{live_run_id}/shadow",
                    json={
                        "tenant_id": tenant_id,
                        "candidate_version": "v2.0.0",
                        "steps": [
                            {
                                "tool_name": "read_metrics",
                                "caller_role": "write",
                                "args": {"window": "5m"},
                                "downstream_url": "http://mock-tool.local/metrics",
                                "estimated_cost_micros": 10_000,
                            },
                            {
                                "tool_name": "apply_mutation",
                                "caller_role": "write",
                                "args": {"action": "scale", "replicas": 3},
                                "downstream_url": "http://mock-tool.local/mutate",
                                "estimated_cost_micros": 25_000,
                            },
                        ],
                    },
                )
                assert sched.status_code == 202
                shadow_run_id = sched.json()["shadow_run_id"]

                diff_resp: httpx.Response | None = None
                for _ in range(100):
                    candidate = await client.get(
                        f"/v1/runs/{live_run_id}/diff",
                        params={"tenant_id": tenant_id, "shadow_run_id": shadow_run_id},
                    )
                    if candidate.status_code == 200:
                        diff_resp = candidate
                        break
                    await asyncio.sleep(0.01)

                assert diff_resp is not None
                diff_data = diff_resp.json()
                assert diff_data["tool_sequence_match"] is True
                assert diff_data["diff_summary"]["live_tool_sequence"] == [
                    "read_metrics",
                    "apply_mutation",
                ]
                assert diff_data["diff_summary"]["shadow_tool_sequence"] == [
                    "read_metrics",
                    "apply_mutation",
                ]
                assert diff_data["diff_summary"]["step_count_delta"] == 0
                assert diff_data["diff_summary"]["step_diffs"] == []
        finally:
            await _cleanup_tenant_data(app, redis_client, tenant_id)
