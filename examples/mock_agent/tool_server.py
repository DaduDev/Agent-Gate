"""Standalone mock downstream tool server for demos and load tests."""

import asyncio
from collections import defaultdict
from typing import Any

from fastapi import FastAPI, Header, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

app = FastAPI(title="agent-gate-mock-tools", version="0.1.0")

_mutation_counts: dict[str, int] = defaultdict(int)
_flaky_attempts: dict[str, int] = defaultdict(int)


class MetricsRequest(BaseModel):
    """Input payload for read_metrics."""

    window: str = "5m"
    service: str = "checkout"


class MutationRequest(BaseModel):
    """Input payload for apply_mutation."""

    action: str = "scale"
    replicas: int = 2


class FlakyRequest(BaseModel):
    """Input payload for flaky_tool."""

    key: str = "default"
    fail_times: int = Field(default=2, ge=0)


class SlowStreamRequest(BaseModel):
    """Input payload for slow_stream_tool."""

    delay_seconds: float = Field(default=0.5, ge=0.0, le=30.0)
    payload: dict[str, Any] = Field(default_factory=dict)


@app.post("/tools/read_metrics")
async def read_metrics(req: MetricsRequest) -> dict[str, Any]:
    """Fast synthetic read tool."""
    return {
        "service": req.service,
        "window": req.window,
        "cpu_pct": 42.5,
        "memory_mb": 512,
        "status": "ok",
    }


@app.post("/tools/apply_mutation")
async def apply_mutation(
    req: MutationRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> dict[str, Any]:
    """Write tool counting executions per Idempotency-Key in memory."""
    key = idempotency_key or "no-key"
    _mutation_counts[key] += 1
    return {
        "applied": True,
        "action": req.action,
        "replicas": req.replicas,
        "idempotency_key": idempotency_key,
        "execution_count": _mutation_counts[key],
    }


@app.post("/tools/flaky_tool")
async def flaky_tool(req: FlakyRequest) -> JSONResponse:
    """Return 503 for the first fail_times attempts per key, then 200."""
    _flaky_attempts[req.key] += 1
    attempt = _flaky_attempts[req.key]
    if attempt <= req.fail_times:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"error": "upstream temporarily unavailable", "attempt": attempt},
        )
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={"ok": True, "attempt": attempt},
    )


@app.post("/tools/slow_stream_tool")
async def slow_stream_tool(req: SlowStreamRequest) -> dict[str, Any]:
    """Simulate a slow async downstream call without blocking the event loop."""
    await asyncio.sleep(req.delay_seconds)
    return {"completed": True, "delay_seconds": req.delay_seconds, "echo": req.payload}
