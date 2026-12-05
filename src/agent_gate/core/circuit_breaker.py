"""Atomic Redis Lua circuit breaker for budget caps and runaway loop detection."""

import hashlib
import json
import logging
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from redis.asyncio import Redis
from redis.commands.core import AsyncScript
from redis.exceptions import (
    BusyLoadingError,
    RedisError,
)
from redis.exceptions import (
    ConnectionError as RedisConnectionError,
)
from redis.exceptions import (
    TimeoutError as RedisTimeoutError,
)

logger = logging.getLogger(__name__)

_LUA_SCRIPT_PATH = Path(__file__).parent / "lua" / "breaker.lua"
_DEFAULT_BUDGET_TTL_SECONDS = 3600
_DEFAULT_LOOP_TTL_SECONDS = 900
_REDIS_OUTAGE_EXCEPTIONS = (
    RedisConnectionError,
    RedisTimeoutError,
    BusyLoadingError,
)


class AccessLevel(StrEnum):
    """Tool access classification controlling outage fail-closed/fail-open behavior."""

    READ = "read"
    WRITE = "write"
    ADMIN = "admin"


class BreakerReason(StrEnum):
    """Outcome reason returned by the circuit breaker."""

    ALLOWED = "ALLOWED"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    LOOP_DETECTED = "LOOP_DETECTED"
    CIRCUIT_OPEN = "CIRCUIT_OPEN"
    FAIL_OPEN_READ = "FAIL_OPEN_READ"


@dataclass(frozen=True, slots=True)
class CircuitBreakerResult:
    """Result of an atomic budget + loop circuit-breaker check."""

    allowed: bool
    reason: BreakerReason
    budget_used_micros: int
    loop_count: int
    args_sha256: str
    budget_ttl_remaining: int = 0


def canonicalize_args_sha256(args: dict[str, Any]) -> str:
    """Canonicalize tool arguments with sorted keys and return their SHA-256 hex digest."""
    canonical = json.dumps(args, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_budget_key(tenant_id: str, mode: str = "live") -> str:
    """Build the Redis key for a tenant's fixed-window budget counter."""
    if mode not in ("live", "shadow"):
        raise ValueError(f"Unsupported mode: {mode!r}")
    if mode == "shadow":
        return f"ag:{{{tenant_id}}}:shadow:budget"
    return f"ag:{{{tenant_id}}}:budget"


def build_loop_key(
    tenant_id: str,
    run_id: str,
    tool_name: str,
    args_sha256: str,
    mode: str = "live",
) -> str:
    """Build the Redis key for identical-call loop detection within a tenant and run."""
    if mode not in ("live", "shadow"):
        raise ValueError(f"Unsupported mode: {mode!r}")
    if mode == "shadow":
        return f"ag:{{{tenant_id}}}:shadow:loop:{run_id}:{tool_name}:{args_sha256}"
    return f"ag:{{{tenant_id}}}:loop:{run_id}:{tool_name}:{args_sha256}"


class CircuitBreaker:
    """Atomic Redis Lua circuit breaker enforcing budget caps and loop detection."""

    def __init__(
        self,
        redis_client: Redis,
        *,
        fail_open_reads: bool = True,
        budget_ttl_seconds: int = _DEFAULT_BUDGET_TTL_SECONDS,
        loop_ttl_seconds: int = _DEFAULT_LOOP_TTL_SECONDS,
    ) -> None:
        if budget_ttl_seconds <= 0:
            raise ValueError("budget_ttl_seconds must be positive")
        if loop_ttl_seconds <= 0:
            raise ValueError("loop_ttl_seconds must be positive")

        self._redis = redis_client
        self._fail_open_reads = fail_open_reads
        self._budget_ttl_seconds = budget_ttl_seconds
        self._loop_ttl_seconds = loop_ttl_seconds
        self._lua_source = _LUA_SCRIPT_PATH.read_text(encoding="utf-8")
        self._script: AsyncScript = self._redis.register_script(self._lua_source)

    @property
    def script_sha(self) -> str:
        """Return the SHA-1 digest of the registered Lua script."""
        return str(self._script.sha)

    async def preload(self) -> str:
        """Preload the Lua script into Redis script cache via SCRIPT LOAD."""
        sha = await self._redis.script_load(self._lua_source)
        return str(sha)

    async def check_and_consume(
        self,
        *,
        tenant_id: str,
        run_id: str,
        tool_name: str,
        access_level: AccessLevel | str,
        args: dict[str, Any],
        cost_micros: int,
        max_budget_micros: int,
        max_loop_calls: int,
        mode: str = "live",
        budget_ttl_seconds: int | None = None,
        loop_ttl_seconds: int | None = None,
    ) -> CircuitBreakerResult:
        """Atomically check budget and loop limits and increment counters only if allowed."""
        if cost_micros < 0:
            raise ValueError("cost_micros must be non-negative")
        if max_budget_micros < 0:
            raise ValueError("max_budget_micros must be non-negative")
        if max_loop_calls < 1:
            raise ValueError("max_loop_calls must be at least 1")

        normalized_access = AccessLevel(access_level)
        args_sha = canonicalize_args_sha256(args)
        budget_key = build_budget_key(tenant_id, mode=mode)
        loop_key = build_loop_key(tenant_id, run_id, tool_name, args_sha, mode=mode)
        effective_budget_ttl = (
            budget_ttl_seconds if budget_ttl_seconds is not None else self._budget_ttl_seconds
        )
        effective_loop_ttl = (
            loop_ttl_seconds if loop_ttl_seconds is not None else self._loop_ttl_seconds
        )
        if effective_budget_ttl <= 0 or effective_loop_ttl <= 0:
            raise ValueError("TTL values must be positive")

        try:
            raw_result = await self._script(
                keys=[budget_key, loop_key],
                args=[
                    cost_micros,
                    max_budget_micros,
                    effective_budget_ttl,
                    max_loop_calls,
                    effective_loop_ttl,
                ],
            )
        except _REDIS_OUTAGE_EXCEPTIONS as exc:
            return self._handle_redis_outage(
                exc=exc,
                tenant_id=tenant_id,
                run_id=run_id,
                tool_name=tool_name,
                access_level=normalized_access,
                args_sha=args_sha,
            )

        allowed_flag, reason_raw, budget_used, loop_count, ttl_remaining = raw_result
        reason_str = (
            reason_raw.decode("utf-8") if isinstance(reason_raw, bytes) else str(reason_raw)
        )
        return CircuitBreakerResult(
            allowed=bool(int(allowed_flag)),
            reason=BreakerReason(reason_str),
            budget_used_micros=int(budget_used),
            loop_count=int(loop_count),
            args_sha256=args_sha,
            budget_ttl_remaining=int(ttl_remaining),
        )

    def _handle_redis_outage(
        self,
        *,
        exc: RedisError,
        tenant_id: str,
        run_id: str,
        tool_name: str,
        access_level: AccessLevel,
        args_sha: str,
    ) -> CircuitBreakerResult:
        """Apply fail-closed for write/admin tools and configurable fail-open for read tools."""
        if access_level is AccessLevel.READ and self._fail_open_reads:
            logger.warning(
                "circuit_breaker_redis_outage_fail_open",
                extra={
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "tool_name": tool_name,
                    "access_level": access_level.value,
                    "error": repr(exc),
                },
            )
            return CircuitBreakerResult(
                allowed=True,
                reason=BreakerReason.FAIL_OPEN_READ,
                budget_used_micros=0,
                loop_count=0,
                args_sha256=args_sha,
                budget_ttl_remaining=0,
            )

        logger.warning(
            "circuit_breaker_redis_outage_fail_closed",
            extra={
                "tenant_id": tenant_id,
                "run_id": run_id,
                "tool_name": tool_name,
                "access_level": access_level.value,
                "fail_open_reads": self._fail_open_reads,
                "error": repr(exc),
            },
        )
        return CircuitBreakerResult(
            allowed=False,
            reason=BreakerReason.CIRCUIT_OPEN,
            budget_used_micros=0,
            loop_count=0,
            args_sha256=args_sha,
            budget_ttl_remaining=0,
        )
