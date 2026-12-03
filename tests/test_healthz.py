"""Integration tests for FastAPI lifespan and /healthz endpoint."""

from unittest.mock import AsyncMock

from httpx import ASGITransport, AsyncClient
from redis.exceptions import ConnectionError as RedisConnectionError

from agent_gate.config import Settings
from agent_gate.main import create_app


async def test_healthz_live(settings: Settings) -> None:
    """GET /healthz returns 200 with ok status for live Postgres and Redis."""
    app = create_app(settings)

    async with (
        app.router.lifespan_context(app),
        AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client,
    ):
        response = await client.get("/healthz")

    assert response.status_code == 200
    payload = response.json()
    assert payload == {
        "status": "ok",
        "components": {
            "postgres": {"status": "ok"},
            "redis": {"status": "ok"},
        },
    }


async def test_healthz_degraded_when_redis_fails(settings: Settings) -> None:
    """GET /healthz returns 503 with component details if Redis PING fails."""
    app = create_app(settings)

    async with app.router.lifespan_context(app):
        original_ping = app.state.redis.ping
        app.state.redis.ping = AsyncMock(side_effect=RedisConnectionError("redis down"))
        try:
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://test",
            ) as client:
                response = await client.get("/healthz")
        finally:
            app.state.redis.ping = original_ping

    assert response.status_code == 503
    payload = response.json()
    assert payload["status"] == "degraded"
    assert payload["components"]["postgres"] == {"status": "ok"}
    assert payload["components"]["redis"]["status"] == "error"
    assert "redis down" in payload["components"]["redis"]["detail"]
