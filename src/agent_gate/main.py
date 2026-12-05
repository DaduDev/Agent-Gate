"""FastAPI application entrypoint, lifespan management, and health check."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from opentelemetry.sdk.trace import TracerProvider
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from agent_gate.api.execute import router as execute_router
from agent_gate.api.policies import router as policies_router
from agent_gate.api.shadow import router as shadow_router
from agent_gate.config import Settings, get_settings
from agent_gate.core.circuit_breaker import CircuitBreaker
from agent_gate.core.idempotency import IdempotencyStore
from agent_gate.core.policy_engine import PolicyCache
from agent_gate.core.shadow_diff import ShadowRunner
from agent_gate.core.telemetry import setup_telemetry, shutdown_telemetry

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize and cleanly dispose Postgres, Redis, HTTP client, OTel, and ShadowRunner."""
    settings: Settings = app.state.settings

    engine: AsyncEngine = create_async_engine(
        settings.database_url,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_pre_ping=settings.db_pool_pre_ping,
        pool_recycle=settings.db_pool_recycle,
    )
    sessionmaker = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )
    redis_client = Redis.from_url(
        settings.redis_url,
        decode_responses=False,
        socket_connect_timeout=settings.redis_socket_connect_timeout,
        socket_timeout=settings.redis_socket_timeout,
    )
    circuit_breaker = CircuitBreaker(
        redis_client,
        fail_open_reads=settings.breaker_fail_open_reads,
    )
    idempotency_store = IdempotencyStore(
        sessionmaker,
        lease_ttl_seconds=settings.idempotency_lease_ttl_seconds,
    )
    policy_cache = PolicyCache(ttl_seconds=settings.policy_cache_ttl_seconds)
    http_client = httpx.AsyncClient(
        timeout=settings.downstream_timeout_seconds,
        follow_redirects=False,
        limits=httpx.Limits(
            max_connections=200,
            max_keepalive_connections=100,
            keepalive_expiry=30.0,
        ),
    )

    tracer_provider: TracerProvider | None = None
    if settings.otel_enabled:
        tracer_provider = setup_telemetry(
            app,
            http_client=http_client,
            endpoint=settings.otel_exporter_otlp_endpoint,
        )

    shadow_runner = ShadowRunner(
        settings=settings,
        session_factory=sessionmaker,
        circuit_breaker=circuit_breaker,
        idempotency_store=idempotency_store,
        http_client_getter=lambda: app.state.http_client,
        tracer_provider_getter=lambda: app.state.tracer_provider,
        policy_cache=policy_cache,
        max_concurrency=settings.shadow_max_concurrency,
        max_pending_tasks=settings.shadow_max_pending_tasks,
    )

    try:
        await circuit_breaker.preload()
    except RedisError as exc:
        logger.warning(
            "circuit_breaker_lua_preload_failed",
            extra={"error": repr(exc)},
        )

    app.state.engine = engine
    app.state.sessionmaker = sessionmaker
    app.state.redis = redis_client
    app.state.circuit_breaker = circuit_breaker
    app.state.idempotency_store = idempotency_store
    app.state.policy_cache = policy_cache
    app.state.http_client = http_client
    app.state.tracer_provider = tracer_provider
    app.state.shadow_runner = shadow_runner

    try:
        yield
    finally:
        await shadow_runner.shutdown()
        if tracer_provider is not None:
            shutdown_telemetry(
                app,
                http_client=app.state.http_client,
                provider=tracer_provider,
            )
        await app.state.http_client.aclose()
        await redis_client.aclose()
        await engine.dispose()


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""
    resolved_settings = settings or get_settings()
    application = FastAPI(
        title="agent-gate",
        version="0.1.0",
        lifespan=lifespan,
    )
    application.state.settings = resolved_settings
    application.include_router(policies_router)
    application.include_router(execute_router)
    application.include_router(shadow_router)

    @application.get("/healthz")
    async def healthz(request: Request) -> JSONResponse:
        """Check live connectivity to Postgres and Redis."""
        components: dict[str, dict[str, Any]] = {}
        healthy = True

        session_factory: async_sessionmaker[AsyncSession] = request.app.state.sessionmaker
        try:
            async with session_factory() as session:
                await session.execute(text("SELECT 1"))
            components["postgres"] = {"status": "ok"}
        except Exception as exc:
            healthy = False
            components["postgres"] = {"status": "error", "detail": str(exc)}

        redis_client: Redis = request.app.state.redis
        try:
            pong = await redis_client.ping()
            if pong:
                components["redis"] = {"status": "ok"}
            else:
                healthy = False
                components["redis"] = {"status": "error", "detail": "PING returned falsy"}
        except Exception as exc:
            healthy = False
            components["redis"] = {"status": "error", "detail": str(exc)}

        http_status = status.HTTP_200_OK if healthy else status.HTTP_503_SERVICE_UNAVAILABLE
        return JSONResponse(
            status_code=http_status,
            content={
                "status": "ok" if healthy else "degraded",
                "components": components,
            },
        )

    return application


app = create_app()
