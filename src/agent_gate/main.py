"""FastAPI application entrypoint, lifespan management, and health check."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from agent_gate.config import Settings, get_settings
from agent_gate.core.circuit_breaker import CircuitBreaker

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize and cleanly dispose async Postgres, Redis, and Lua breaker resources."""
    settings: Settings = app.state.settings

    engine: AsyncEngine = create_async_engine(
        settings.database_url,
        pool_pre_ping=True,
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

    try:
        yield
    finally:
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
