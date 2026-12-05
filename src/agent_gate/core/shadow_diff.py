"""Bounded background shadow canary runner and deterministic trajectory differ."""

import asyncio
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx
from opentelemetry.sdk.trace import TracerProvider
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agent_gate.api.execute import ExecuteRequest, execute_tool_pipeline
from agent_gate.config import Settings
from agent_gate.core.circuit_breaker import AccessLevel, CircuitBreaker
from agent_gate.core.idempotency import IdempotencyStore
from agent_gate.core.policy_engine import ExecutionMode, PolicyCache
from agent_gate.db.models import ShadowDiff, ToolInvocation

logger = logging.getLogger(__name__)


class DiffNotFoundError(LookupError):
    """Raised when live or shadow invocations do not exist for the requested tenant/run."""


class ShadowQueueFullError(RuntimeError):
    """Raised when the shadow background task queue reaches capacity."""


class ShadowRunConflictError(RuntimeError):
    """Raised when a duplicate shadow_run_id is already running."""


@dataclass(frozen=True, slots=True)
class ShadowStepSpec:
    """Single candidate tool step to execute in shadow mode."""

    tool_name: str
    caller_role: AccessLevel
    args: dict[str, Any]
    downstream_url: str
    estimated_cost_micros: int = 0
    step_index: int | None = None
    timeout_seconds: float | None = None


def _build_step_snapshot(inv: ToolInvocation) -> dict[str, Any]:
    """Extract comparable non-secret fields from a ToolInvocation row."""
    return {
        "tool_name": inv.tool_name,
        "args_sha256": inv.args_sha256,
        "decision": inv.decision,
    }


def _compute_step_diffs(
    live_invocations: list[ToolInvocation],
    shadow_invocations: list[ToolInvocation],
) -> list[dict[str, Any]]:
    """Compute ordered per-step differences between live and shadow invocations."""
    diffs: list[dict[str, Any]] = []
    max_len = max(len(live_invocations), len(shadow_invocations))

    for idx in range(max_len):
        live_inv = live_invocations[idx] if idx < len(live_invocations) else None
        shadow_inv = shadow_invocations[idx] if idx < len(shadow_invocations) else None

        if live_inv is None or shadow_inv is None:
            step_idx = shadow_inv.step_index if shadow_inv is not None else live_inv.step_index  # type: ignore[union-attr]
            diffs.append(
                {
                    "step_index": step_idx,
                    "changed_fields": ["missing_step"],
                    "live": _build_step_snapshot(live_inv) if live_inv is not None else None,
                    "shadow": _build_step_snapshot(shadow_inv) if shadow_inv is not None else None,
                }
            )
            continue

        changed_fields: list[str] = []
        if live_inv.tool_name != shadow_inv.tool_name:
            changed_fields.append("tool_name")
        if live_inv.args_sha256 != shadow_inv.args_sha256:
            changed_fields.append("args_sha256")
        expected_write_stub = live_inv.decision == "allow" and shadow_inv.decision == "stubbed"
        if live_inv.decision != shadow_inv.decision and not expected_write_stub:
            changed_fields.append("decision")

        if changed_fields:
            diffs.append(
                {
                    "step_index": shadow_inv.step_index,
                    "changed_fields": changed_fields,
                    "live": _build_step_snapshot(live_inv),
                    "shadow": _build_step_snapshot(shadow_inv),
                }
            )

    return diffs


async def compute_trajectory_diff(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    tenant_id: str,
    live_run_id: str,
    shadow_run_id: str,
    candidate_version: str,
) -> ShadowDiff:
    """Compute and persist a deterministic ShadowDiff between live and shadow runs."""
    async with session_factory() as session:
        live_stmt = (
            select(ToolInvocation)
            .where(
                ToolInvocation.tenant_id == tenant_id,
                ToolInvocation.run_id == live_run_id,
                ToolInvocation.mode == ExecutionMode.LIVE.value,
                ToolInvocation.decision != "replay_cached",
            )
            .order_by(ToolInvocation.step_index.asc(), ToolInvocation.created_at.asc())
        )
        shadow_stmt = (
            select(ToolInvocation)
            .where(
                ToolInvocation.tenant_id == tenant_id,
                ToolInvocation.run_id == shadow_run_id,
                ToolInvocation.mode == ExecutionMode.SHADOW.value,
                ToolInvocation.decision != "replay_cached",
            )
            .order_by(ToolInvocation.step_index.asc(), ToolInvocation.created_at.asc())
        )

        live_invocations = list((await session.execute(live_stmt)).scalars().all())
        shadow_invocations = list((await session.execute(shadow_stmt)).scalars().all())

    if not live_invocations or not shadow_invocations:
        raise DiffNotFoundError(
            f"Missing live or shadow invocations for tenant={tenant_id!r}, "
            f"live_run_id={live_run_id!r}, shadow_run_id={shadow_run_id!r}"
        )

    live_tool_sequence = [inv.tool_name for inv in live_invocations]
    shadow_tool_sequence = [inv.tool_name for inv in shadow_invocations]
    tool_sequence_match = live_tool_sequence == shadow_tool_sequence

    step_diffs = _compute_step_diffs(live_invocations, shadow_invocations)
    stubbed_writes = [
        {
            "step_index": inv.step_index,
            "tool_name": inv.tool_name,
            "args_sha256": inv.args_sha256,
        }
        for inv in shadow_invocations
        if inv.decision == "stubbed"
    ]
    step_count_delta = len(shadow_invocations) - len(live_invocations)

    live_cost_micros = sum(inv.cost_micros for inv in live_invocations)
    shadow_cost_micros = sum(inv.cost_micros for inv in shadow_invocations)
    cost_delta_micros = shadow_cost_micros - live_cost_micros

    live_latency_ms = sum(
        inv.gateway_overhead_ms + (inv.upstream_latency_ms or 0.0) for inv in live_invocations
    )
    shadow_latency_ms = sum(
        inv.gateway_overhead_ms + (inv.upstream_latency_ms or 0.0) for inv in shadow_invocations
    )
    latency_delta_ms = shadow_latency_ms - live_latency_ms

    stubbed_tool_names = {inv.tool_name for inv in shadow_invocations if inv.decision == "stubbed"}
    live_read_latency_ms = sum(
        inv.gateway_overhead_ms + (inv.upstream_latency_ms or 0.0)
        for inv in live_invocations
        if inv.decision != "stubbed" and inv.tool_name not in stubbed_tool_names
    )
    shadow_read_latency_ms = sum(
        inv.gateway_overhead_ms + (inv.upstream_latency_ms or 0.0)
        for inv in shadow_invocations
        if inv.decision != "stubbed" and inv.tool_name not in stubbed_tool_names
    )
    read_only_latency_delta_ms = shadow_read_latency_ms - live_read_latency_ms

    diff_summary: dict[str, Any] = {
        "live_tool_sequence": live_tool_sequence,
        "shadow_tool_sequence": shadow_tool_sequence,
        "step_diffs": step_diffs,
        "stubbed_writes": stubbed_writes,
        "step_count_delta": step_count_delta,
        "cost_delta_micros": cost_delta_micros,
        "latency_delta_ms": latency_delta_ms,
        "live_read_latency_ms": live_read_latency_ms,
        "shadow_read_latency_ms": shadow_read_latency_ms,
        "read_only_latency_delta_ms": read_only_latency_delta_ms,
        "latency_delta_note": (
            "Total latency_delta_ms is informational only because shadow writes are stubbed; "
            "use read_only_latency_delta_ms for apples-to-apples latency comparison."
        ),
    }

    diff_row = ShadowDiff(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        live_run_id=live_run_id,
        shadow_run_id=shadow_run_id,
        candidate_version=candidate_version,
        tool_sequence_match=tool_sequence_match,
        diff_summary=diff_summary,
        live_cost_micros=live_cost_micros,
        shadow_cost_micros=shadow_cost_micros,
        live_latency_ms=live_latency_ms,
        shadow_latency_ms=shadow_latency_ms,
    )

    async with session_factory() as session, session.begin():
        session.add(diff_row)

    return diff_row


class ShadowRunner:
    """Bounded async background runner executing shadow canary trajectories."""

    def __init__(
        self,
        *,
        settings: Settings,
        session_factory: async_sessionmaker[AsyncSession],
        circuit_breaker: CircuitBreaker,
        idempotency_store: IdempotencyStore,
        http_client_getter: Callable[[], httpx.AsyncClient],
        tracer_provider_getter: Callable[[], TracerProvider | None],
        policy_cache: PolicyCache | None = None,
        max_concurrency: int = 10,
        max_pending_tasks: int = 100,
    ) -> None:
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be at least 1")
        if max_pending_tasks < 1:
            raise ValueError("max_pending_tasks must be at least 1")
        self._settings = settings
        self._session_factory = session_factory
        self._circuit_breaker = circuit_breaker
        self._idempotency_store = idempotency_store
        self._http_client_getter = http_client_getter
        self._tracer_provider_getter = tracer_provider_getter
        self._policy_cache = policy_cache
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._max_pending_tasks = max_pending_tasks
        self._tasks: set[asyncio.Task[None]] = set()
        self._in_flight: set[tuple[str, str, str]] = set()

    def is_in_flight(
        self,
        *,
        tenant_id: str,
        live_run_id: str,
        shadow_run_id: str,
    ) -> bool:
        """Return True if the specified shadow run is currently executing."""
        return (tenant_id, live_run_id, shadow_run_id) in self._in_flight

    def schedule_shadow_run(
        self,
        *,
        tenant_id: str,
        live_run_id: str,
        shadow_run_id: str,
        candidate_version: str,
        steps: list[ShadowStepSpec],
    ) -> asyncio.Task[None]:
        """Schedule a bounded background shadow run and retain a strong task reference."""
        key = (tenant_id, live_run_id, shadow_run_id)
        if key in self._in_flight:
            raise ShadowRunConflictError(
                f"Shadow run {shadow_run_id!r} is already in flight for live run {live_run_id!r}"
            )
        if len(self._tasks) >= self._max_pending_tasks:
            raise ShadowQueueFullError("Shadow runner queue is at capacity")

        self._in_flight.add(key)

        task = asyncio.create_task(
            self._run_shadow(
                tenant_id=tenant_id,
                live_run_id=live_run_id,
                shadow_run_id=shadow_run_id,
                candidate_version=candidate_version,
                steps=steps,
            )
        )
        self._tasks.add(task)

        def _on_done(finished: asyncio.Task[None]) -> None:
            self._tasks.discard(finished)
            self._in_flight.discard(key)

        task.add_done_callback(_on_done)
        return task

    async def _run_shadow(
        self,
        *,
        tenant_id: str,
        live_run_id: str,
        shadow_run_id: str,
        candidate_version: str,
        steps: list[ShadowStepSpec],
    ) -> None:
        """Run all candidate steps sequentially under the bounded concurrency semaphore."""
        try:
            async with self._semaphore:
                http_client = self._http_client_getter()
                tracer_provider = self._tracer_provider_getter()

                for idx, step in enumerate(steps):
                    exec_req = ExecuteRequest(
                        tenant_id=tenant_id,
                        run_id=shadow_run_id,
                        step_index=step.step_index if step.step_index is not None else idx,
                        tool_name=step.tool_name,
                        caller_role=step.caller_role,
                        args=step.args,
                        mode=ExecutionMode.SHADOW,
                        idempotency_key=None,
                        estimated_cost_micros=step.estimated_cost_micros,
                        downstream_url=step.downstream_url,
                        timeout_seconds=step.timeout_seconds,
                    )
                    await execute_tool_pipeline(
                        req=exec_req,
                        settings=self._settings,
                        session_factory=self._session_factory,
                        circuit_breaker=self._circuit_breaker,
                        idempotency_store=self._idempotency_store,
                        http_client=http_client,
                        tracer_provider=tracer_provider,
                        policy_cache=self._policy_cache,
                    )

                await compute_trajectory_diff(
                    self._session_factory,
                    tenant_id=tenant_id,
                    live_run_id=live_run_id,
                    shadow_run_id=shadow_run_id,
                    candidate_version=candidate_version,
                )
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception(
                "shadow_run_execution_failed",
                extra={
                    "tenant_id": tenant_id,
                    "live_run_id": live_run_id,
                    "shadow_run_id": shadow_run_id,
                    "candidate_version": candidate_version,
                },
            )

    async def shutdown(self) -> None:
        """Cancel and drain all in-flight shadow tasks during FastAPI shutdown."""
        pending = list(self._tasks)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        self._tasks.clear()
        self._in_flight.clear()
