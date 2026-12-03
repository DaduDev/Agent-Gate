"""Shared pytest fixtures for real Docker Postgres and Redis integration tests."""

import uuid
from collections.abc import AsyncIterator

import pytest
from redis.asyncio import Redis

from agent_gate.config import Settings, get_settings


@pytest.fixture
def settings() -> Settings:
    """Return runtime settings pointing at local Docker Postgres and Redis."""
    return get_settings()


@pytest.fixture
async def redis_client(settings: Settings) -> AsyncIterator[Redis]:
    """Provide a real async Redis client and clean up keys created with test prefix."""
    client = Redis.from_url(
        settings.redis_url,
        decode_responses=False,
        socket_connect_timeout=settings.redis_socket_connect_timeout,
        socket_timeout=settings.redis_socket_timeout,
    )
    try:
        await client.ping()
        yield client
    finally:
        await client.aclose()


@pytest.fixture
def unique_id() -> str:
    """Generate a unique identifier to isolate concurrent/repeated test runs."""
    return uuid.uuid4().hex
