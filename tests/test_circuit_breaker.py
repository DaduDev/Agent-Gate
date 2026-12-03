"""Real Redis integration and fault-injection tests for the Lua circuit breaker."""

import asyncio
import logging
from unittest.mock import AsyncMock

import pytest
from redis.asyncio import Redis
from redis.exceptions import (
    BusyLoadingError,
    ResponseError,
)
from redis.exceptions import (
    ConnectionError as RedisConnectionError,
)
from redis.exceptions import (
    TimeoutError as RedisTimeoutError,
)

from agent_gate.core.circuit_breaker import (
    AccessLevel,
    BreakerReason,
    CircuitBreaker,
    build_budget_key,
    build_loop_key,
    canonicalize_args_sha256,
)


async def test_budget_race_condition(redis_client: Redis, unique_id: str) -> None:
    """20 concurrent calls costing 100k each against a 500k cap allow exactly 5."""
    tenant_id = f"tenant-race-{unique_id}"
    run_id = f"run-race-{unique_id}"
    budget_key = build_budget_key(tenant_id)
    assert budget_key == f"ag:{{{tenant_id}}}:budget"
    await redis_client.delete(budget_key)

    breaker = CircuitBreaker(redis_client)
    await breaker.preload()

    try:
        tasks = [
            breaker.check_and_consume(
                tenant_id=tenant_id,
                run_id=run_id,
                tool_name="search_docs",
                access_level=AccessLevel.READ,
                args={"query": f"item-{idx}"},
                cost_micros=100_000,
                max_budget_micros=500_000,
                max_loop_calls=10,
            )
            for idx in range(20)
        ]
        results = await asyncio.gather(*tasks)

        allowed = [r for r in results if r.allowed]
        rejected = [r for r in results if not r.allowed]

        assert len(allowed) == 5
        assert len(rejected) == 15
        assert all(r.reason is BreakerReason.ALLOWED for r in allowed)
        assert all(r.reason is BreakerReason.BUDGET_EXCEEDED for r in rejected)
        assert all(r.budget_ttl_remaining > 0 for r in rejected)

        raw_budget = await redis_client.get(budget_key)
        assert raw_budget is not None
        assert int(raw_budget) == 500_000
        assert await redis_client.ttl(budget_key) > 0
    finally:
        keys = [k async for k in redis_client.scan_iter(f"ag:{{{tenant_id}}}:*")]
        await redis_client.delete(budget_key, *keys)


async def test_loop_detection_canonical_json(redis_client: Redis, unique_id: str) -> None:
    """Shuffled dict keys hash identically, trip LOOP_DETECTED, and do not charge budget."""
    tenant_id = f"tenant-loop-{unique_id}"
    run_id = f"run-loop-{unique_id}"
    tool_name = "fetch_customer"

    args_variant_1 = {"customer_id": "cust_1", "filters": {"active": True, "region": "us"}}
    args_variant_2 = {"filters": {"region": "us", "active": True}, "customer_id": "cust_1"}
    args_variant_3 = {"filters": {"active": True, "region": "us"}, "customer_id": "cust_1"}
    args_variant_4 = {"customer_id": "cust_1", "filters": {"region": "us", "active": True}}

    expected_sha = canonicalize_args_sha256(args_variant_1)
    assert expected_sha == canonicalize_args_sha256(args_variant_2)

    budget_key = build_budget_key(tenant_id)
    loop_key = build_loop_key(tenant_id, run_id, tool_name, expected_sha)
    assert loop_key == f"ag:{{{tenant_id}}}:loop:{run_id}:{tool_name}:{expected_sha}"
    await redis_client.delete(budget_key, loop_key)

    breaker = CircuitBreaker(redis_client)

    try:
        r1 = await breaker.check_and_consume(
            tenant_id=tenant_id,
            run_id=run_id,
            tool_name=tool_name,
            access_level=AccessLevel.READ,
            args=args_variant_1,
            cost_micros=25_000,
            max_budget_micros=1_000_000,
            max_loop_calls=3,
        )
        r2 = await breaker.check_and_consume(
            tenant_id=tenant_id,
            run_id=run_id,
            tool_name=tool_name,
            access_level=AccessLevel.READ,
            args=args_variant_2,
            cost_micros=25_000,
            max_budget_micros=1_000_000,
            max_loop_calls=3,
        )
        r3 = await breaker.check_and_consume(
            tenant_id=tenant_id,
            run_id=run_id,
            tool_name=tool_name,
            access_level=AccessLevel.READ,
            args=args_variant_3,
            cost_micros=25_000,
            max_budget_micros=1_000_000,
            max_loop_calls=3,
        )
        r4 = await breaker.check_and_consume(
            tenant_id=tenant_id,
            run_id=run_id,
            tool_name=tool_name,
            access_level=AccessLevel.READ,
            args=args_variant_4,
            cost_micros=25_000,
            max_budget_micros=1_000_000,
            max_loop_calls=3,
        )

        assert (r1.allowed, r1.loop_count) == (True, 1)
        assert (r2.allowed, r2.loop_count) == (True, 2)
        assert (r3.allowed, r3.loop_count) == (True, 3)

        assert r4.allowed is False
        assert r4.reason is BreakerReason.LOOP_DETECTED
        assert r4.budget_used_micros == 75_000
        assert r4.loop_count == 3
        assert r4.budget_ttl_remaining > 0

        # Confirm rejected call mutated neither budget nor loop counters in Redis.
        assert int(await redis_client.get(budget_key)) == 75_000
        assert int(await redis_client.get(loop_key)) == 3
        assert await redis_client.ttl(loop_key) > 0
    finally:
        await redis_client.delete(budget_key, loop_key)


async def test_budget_rejection_does_not_mutate_loop_counter(
    redis_client: Redis, unique_id: str
) -> None:
    """A call rejected due to BUDGET_EXCEEDED must not increment the loop counter."""
    tenant_id = f"tenant-atom-{unique_id}"
    run_id = f"run-atom-{unique_id}"
    tool_name = "charge_card"
    args = {"amount": 500}
    args_sha = canonicalize_args_sha256(args)

    budget_key = build_budget_key(tenant_id)
    loop_key = build_loop_key(tenant_id, run_id, tool_name, args_sha)
    await redis_client.delete(budget_key, loop_key)

    breaker = CircuitBreaker(redis_client)

    try:
        res = await breaker.check_and_consume(
            tenant_id=tenant_id,
            run_id=run_id,
            tool_name=tool_name,
            access_level=AccessLevel.WRITE,
            args=args,
            cost_micros=200_000,
            max_budget_micros=100_000,
            max_loop_calls=5,
        )
        assert res.allowed is False
        assert res.reason is BreakerReason.BUDGET_EXCEEDED
        assert res.budget_ttl_remaining == 0
        assert await redis_client.get(budget_key) is None
        assert await redis_client.get(loop_key) is None
    finally:
        await redis_client.delete(budget_key, loop_key)


async def test_zero_cost_does_not_create_budget_key(redis_client: Redis, unique_id: str) -> None:
    """A zero-cost allowed call skips INCRBY/EXPIRE on budget_key and reports ttl 0."""
    tenant_id = f"tenant-zero-{unique_id}"
    run_id = f"run-zero-{unique_id}"
    tool_name = "ping_tool"
    args = {"ping": True}
    args_sha = canonicalize_args_sha256(args)

    budget_key = build_budget_key(tenant_id)
    loop_key = build_loop_key(tenant_id, run_id, tool_name, args_sha)
    await redis_client.delete(budget_key, loop_key)

    breaker = CircuitBreaker(redis_client)

    try:
        res = await breaker.check_and_consume(
            tenant_id=tenant_id,
            run_id=run_id,
            tool_name=tool_name,
            access_level=AccessLevel.READ,
            args=args,
            cost_micros=0,
            max_budget_micros=100_000,
            max_loop_calls=3,
        )
        assert res.allowed is True
        assert res.budget_used_micros == 0
        assert res.budget_ttl_remaining == 0
        assert res.loop_count == 1
        assert await redis_client.get(budget_key) is None
    finally:
        await redis_client.delete(budget_key, loop_key)


async def test_tenant_isolation_same_run_and_args(redis_client: Redis, unique_id: str) -> None:
    """Different tenants sharing run_id, tool_name, and args must not share loop counters."""
    tenant_a = f"tenant-a-{unique_id}"
    tenant_b = f"tenant-b-{unique_id}"
    shared_run_id = f"shared-run-{unique_id}"
    tool_name = "fetch_customer"
    args = {"customer_id": "cust_42"}
    args_sha = canonicalize_args_sha256(args)

    keys_to_clean = [
        build_budget_key(tenant_a),
        build_budget_key(tenant_b),
        build_loop_key(tenant_a, shared_run_id, tool_name, args_sha),
        build_loop_key(tenant_b, shared_run_id, tool_name, args_sha),
    ]
    await redis_client.delete(*keys_to_clean)

    breaker = CircuitBreaker(redis_client)

    try:
        # Exhaust tenant A's loop limit (max_loop_calls=2).
        a1 = await breaker.check_and_consume(
            tenant_id=tenant_a,
            run_id=shared_run_id,
            tool_name=tool_name,
            access_level=AccessLevel.READ,
            args=args,
            cost_micros=1_000,
            max_budget_micros=100_000,
            max_loop_calls=2,
        )
        a2 = await breaker.check_and_consume(
            tenant_id=tenant_a,
            run_id=shared_run_id,
            tool_name=tool_name,
            access_level=AccessLevel.READ,
            args=args,
            cost_micros=1_000,
            max_budget_micros=100_000,
            max_loop_calls=2,
        )
        a3 = await breaker.check_and_consume(
            tenant_id=tenant_a,
            run_id=shared_run_id,
            tool_name=tool_name,
            access_level=AccessLevel.READ,
            args=args,
            cost_micros=1_000,
            max_budget_micros=100_000,
            max_loop_calls=2,
        )
        assert a1.allowed and a2.allowed
        assert a3.allowed is False
        assert a3.reason is BreakerReason.LOOP_DETECTED

        # Tenant B with identical run_id, tool_name, and args must start fresh at loop_count=1.
        b1 = await breaker.check_and_consume(
            tenant_id=tenant_b,
            run_id=shared_run_id,
            tool_name=tool_name,
            access_level=AccessLevel.READ,
            args=args,
            cost_micros=1_000,
            max_budget_micros=100_000,
            max_loop_calls=2,
        )
        assert b1.allowed is True
        assert b1.loop_count == 1
        assert b1.budget_used_micros == 1_000
    finally:
        await redis_client.delete(*keys_to_clean)


@pytest.mark.parametrize(
    "exc",
    [
        RedisConnectionError("redis connection lost"),
        RedisTimeoutError("redis socket timeout"),
        BusyLoadingError("redis is loading the dataset in memory"),
    ],
)
async def test_redis_outage_fail_closed_vs_fail_open(
    redis_client: Redis,
    caplog: pytest.LogCaptureFixture,
    exc: Exception,
) -> None:
    """On Redis availability errors, write/admin fail closed while read obeys fail_open_reads."""
    breaker_open_reads = CircuitBreaker(redis_client, fail_open_reads=True)
    breaker_open_reads._script = AsyncMock(side_effect=exc)  # type: ignore[assignment]

    with caplog.at_level(logging.WARNING):
        write_res = await breaker_open_reads.check_and_consume(
            tenant_id="t1",
            run_id="r1",
            tool_name="update_record",
            access_level=AccessLevel.WRITE,
            args={"id": 1},
            cost_micros=10_000,
            max_budget_micros=1_000_000,
            max_loop_calls=5,
        )
        admin_res = await breaker_open_reads.check_and_consume(
            tenant_id="t1",
            run_id="r1",
            tool_name="delete_tenant",
            access_level=AccessLevel.ADMIN,
            args={"id": 1},
            cost_micros=10_000,
            max_budget_micros=1_000_000,
            max_loop_calls=5,
        )
        read_open_res = await breaker_open_reads.check_and_consume(
            tenant_id="t1",
            run_id="r1",
            tool_name="get_record",
            access_level=AccessLevel.READ,
            args={"id": 1},
            cost_micros=10_000,
            max_budget_micros=1_000_000,
            max_loop_calls=5,
        )

    assert write_res.allowed is False
    assert write_res.reason is BreakerReason.CIRCUIT_OPEN
    assert admin_res.allowed is False
    assert admin_res.reason is BreakerReason.CIRCUIT_OPEN
    assert read_open_res.allowed is True
    assert read_open_res.reason is BreakerReason.FAIL_OPEN_READ
    assert any("circuit_breaker_redis_outage_fail_open" in rec.message for rec in caplog.records)

    breaker_closed_reads = CircuitBreaker(redis_client, fail_open_reads=False)
    breaker_closed_reads._script = AsyncMock(side_effect=exc)  # type: ignore[assignment]
    read_closed_res = await breaker_closed_reads.check_and_consume(
        tenant_id="t1",
        run_id="r1",
        tool_name="get_record",
        access_level=AccessLevel.READ,
        args={"id": 1},
        cost_micros=10_000,
        max_budget_micros=1_000_000,
        max_loop_calls=5,
    )
    assert read_closed_res.allowed is False
    assert read_closed_res.reason is BreakerReason.CIRCUIT_OPEN


async def test_redis_response_error_not_swallowed(redis_client: Redis) -> None:
    """Lua/protocol ResponseError must propagate loudly even for read tools with fail_open."""
    breaker = CircuitBreaker(redis_client, fail_open_reads=True)
    breaker._script = AsyncMock(  # type: ignore[assignment]
        side_effect=ResponseError("ERR Error running script")
    )

    with pytest.raises(ResponseError, match="ERR Error running script"):
        await breaker.check_and_consume(
            tenant_id="t1",
            run_id="r1",
            tool_name="get_record",
            access_level=AccessLevel.READ,
            args={"id": 1},
            cost_micros=10_000,
            max_budget_micros=1_000_000,
            max_loop_calls=5,
        )


def test_canonicalize_args_rejects_nan() -> None:
    """Non-standard JSON float values such as NaN must raise ValueError."""
    with pytest.raises(ValueError, match="Out of range float values"):
        canonicalize_args_sha256({"threshold": float("nan")})
