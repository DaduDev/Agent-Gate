"""Tool authorization and execution proxy endpoints."""

import asyncio
import logging
import time
import uuid
from typing import Any

import httpx
from fastapi import APIRouter, Request, status
from fastapi.responses import JSONResponse
from opentelemetry.sdk.trace import TracerProvider
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agent_gate.config import Settings
from agent_gate.core.circuit_breaker import (
    AccessLevel,
    BreakerReason,
    CircuitBreaker,
    CircuitBreakerResult,
    canonicalize_args_sha256,
)
from agent_gate.core.idempotency import ClaimOutcome, IdempotencyStore
from agent_gate.core.policy_engine import (
    CachedPolicy,
    ExecutionMode,
    PolicyCache,
    PolicyDecision,
    PolicyEvaluationResult,
    evaluate_policy,
)
from agent_gate.core.redactor import redact_pii
from agent_gate.core.ssrf import SSRFError, validate_downstream_url
from agent_gate.core.telemetry import get_tracer
from agent_gate.db.models import ToolInvocation, ToolPolicy

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1/tools", tags=["tools"])


class AuthorizeRequest(BaseModel):
    """Request payload for POST /v1/tools/authorize."""

    tenant_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    step_index: int = Field(ge=0)
    tool_name: str = Field(min_length=1)
    caller_role: AccessLevel
    args: dict[str, Any] = Field(default_factory=dict)
    mode: ExecutionMode = ExecutionMode.LIVE
    idempotency_key: str | None = None
    estimated_cost_micros: int = Field(default=0, ge=0)


class ExecuteRequest(AuthorizeRequest):
    """Request payload for POST /v1/tools/execute."""

    downstream_url: str = Field(min_length=1)
    timeout_seconds: float | None = Field(default=None, gt=0)


class ToolDecisionResponse(BaseModel):
    """Response payload returned by /v1/tools/authorize and /v1/tools/execute."""

    decision: str
    deny_reason: str | None = None
    args_sha256: str | None = None
    upstream_status: int | None = None
    response_payload: dict[str, Any] | None = None
    gateway_overhead_ms: float
    upstream_latency_ms: float | None = None
    cost_micros: int = 0


def _compute_gateway_overhead_ms(
    start_perf: float,
    upstream_latency_ms: float | None = None,
) -> float:
    """Compute gateway overhead in milliseconds, excluding upstream latency."""
    total_ms = (time.perf_counter() - start_perf) * 1000.0
    overhead = total_ms - (upstream_latency_ms or 0.0)
    return max(0.0, overhead)


async def _fetch_policy(
    session_factory: async_sessionmaker[AsyncSession],
    tenant_id: str,
    tool_name: str,
    policy_cache: PolicyCache | None = None,
) -> CachedPolicy | ToolPolicy | None:
    """Load ToolPolicy from TTL cache or Postgres in a short read session."""
    if policy_cache is not None:
        hit, cached = policy_cache.get(tenant_id, tool_name)
        if hit:
            return cached

    async with session_factory() as session:
        stmt = select(ToolPolicy).where(
            ToolPolicy.tenant_id == tenant_id,
            ToolPolicy.tool_name == tool_name,
        )
        policy = (await session.execute(stmt)).scalar_one_or_none()

    if policy_cache is not None:
        snapshot = CachedPolicy.from_model(policy) if policy is not None else None
        policy_cache.set(tenant_id, tool_name, snapshot)
        return snapshot

    return policy


async def _record_invocation(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    req: AuthorizeRequest,
    args_sha256: str | None,
    args_redacted: dict[str, Any],
    decision: str,
    deny_reason: str | None = None,
    upstream_status: int | None = None,
    response_payload: dict[str, Any] | None = None,
    gateway_overhead_ms: float,
    upstream_latency_ms: float | None = None,
    cost_micros: int = 0,
) -> None:
    """Append an audit row to tool_invocations in its own short committed transaction."""
    async with session_factory() as session, session.begin():
        invocation = ToolInvocation(
            id=uuid.uuid4(),
            tenant_id=req.tenant_id,
            run_id=req.run_id,
            step_index=req.step_index,
            mode=req.mode.value,
            tool_name=req.tool_name,
            idempotency_key=req.idempotency_key,
            args_sha256=args_sha256,
            args_redacted=args_redacted,
            decision=decision,
            deny_reason=deny_reason,
            upstream_status=upstream_status,
            response_payload=response_payload,
            gateway_overhead_ms=gateway_overhead_ms,
            upstream_latency_ms=upstream_latency_ms,
            cost_micros=cost_micros,
        )
        session.add(invocation)


def _policy_http_status(policy_res: PolicyEvaluationResult) -> int:
    """Map PolicyEvaluationResult to its HTTP response status code."""
    if policy_res.decision in (PolicyDecision.STUBBED, PolicyDecision.PENDING_APPROVAL):
        return status.HTTP_200_OK
    if policy_res.reason and (
        policy_res.reason.startswith("INVALID_PARAMS")
        or policy_res.reason == "MISSING_IDEMPOTENCY_KEY"
    ):
        return status.HTTP_422_UNPROCESSABLE_CONTENT
    return status.HTTP_403_FORBIDDEN


def _breaker_rejection_response(
    *,
    breaker_res: CircuitBreakerResult,
    args_sha256: str,
    overhead_ms: float,
) -> JSONResponse:
    """Build HTTP 429/503 JSONResponse for a rejected circuit-breaker check."""
    headers: dict[str, str] = {}
    if breaker_res.reason is BreakerReason.BUDGET_EXCEEDED:
        http_status = status.HTTP_429_TOO_MANY_REQUESTS
        headers["Retry-After"] = str(breaker_res.budget_ttl_remaining)
    elif breaker_res.reason is BreakerReason.LOOP_DETECTED:
        http_status = status.HTTP_429_TOO_MANY_REQUESTS
    else:
        http_status = status.HTTP_503_SERVICE_UNAVAILABLE

    body = ToolDecisionResponse(
        decision="circuit_open",
        deny_reason=breaker_res.reason.value,
        args_sha256=args_sha256,
        gateway_overhead_ms=overhead_ms,
        cost_micros=0,
    )
    return JSONResponse(
        status_code=http_status,
        content=body.model_dump(mode="json"),
        headers=headers,
    )


def _requires_live_write_idempotency(
    mode: ExecutionMode,
    access_level: AccessLevel,
) -> bool:
    """Return True if the request is a live write/admin call requiring idempotency."""
    return mode is ExecutionMode.LIVE and access_level in (
        AccessLevel.WRITE,
        AccessLevel.ADMIN,
    )


def _parse_upstream_payload(resp: httpx.Response) -> dict[str, Any]:
    """Normalize an HTTP response body into a JSONB-compatible dictionary."""
    if not resp.content:
        return {}
    try:
        parsed = resp.json()
    except ValueError:
        return {"raw_text": resp.text}
    if isinstance(parsed, dict):
        return parsed
    return {"data": parsed}


async def _run_step_a(
    *,
    req: AuthorizeRequest,
    req_start: float,
    session_factory: async_sessionmaker[AsyncSession],
    settings: Settings,
    policy_cache: PolicyCache | None = None,
    downstream_url: str | None = None,
) -> tuple[str, dict[str, Any], PolicyEvaluationResult] | tuple[JSONResponse, str]:
    """Execute Step A: args hashing, PII redaction, policy check, and SSRF validation."""
    try:
        args_sha256 = canonicalize_args_sha256(req.args)
    except ValueError as exc:
        overhead_ms = _compute_gateway_overhead_ms(req_start)
        body = ToolDecisionResponse(
            decision="deny",
            deny_reason=f"INVALID_ARGS_JSON: {exc}",
            gateway_overhead_ms=overhead_ms,
        )
        return (
            JSONResponse(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                content=body.model_dump(mode="json"),
            ),
            "deny",
        )

    args_redacted = redact_pii(req.args)
    policy = await _fetch_policy(session_factory, req.tenant_id, req.tool_name, policy_cache)
    policy_res = evaluate_policy(
        policy=policy,
        tool_name=req.tool_name,
        caller_role=req.caller_role,
        args=req.args,
        mode=req.mode,
        idempotency_key=req.idempotency_key,
    )

    if policy_res.decision is not PolicyDecision.ALLOW:
        overhead_ms = _compute_gateway_overhead_ms(req_start)
        await _record_invocation(
            session_factory,
            req=req,
            args_sha256=args_sha256,
            args_redacted=args_redacted,
            decision=policy_res.decision.value,
            deny_reason=policy_res.reason,
            response_payload=policy_res.stub_payload,
            gateway_overhead_ms=overhead_ms,
            cost_micros=0,
        )
        body = ToolDecisionResponse(
            decision=policy_res.decision.value,
            deny_reason=policy_res.reason,
            args_sha256=args_sha256,
            response_payload=policy_res.stub_payload,
            gateway_overhead_ms=overhead_ms,
            cost_micros=0,
        )
        return (
            JSONResponse(
                status_code=_policy_http_status(policy_res),
                content=body.model_dump(mode="json"),
            ),
            policy_res.decision.value,
        )

    if downstream_url is not None:
        try:
            await validate_downstream_url(
                downstream_url,
                allowed_hosts=settings.allowed_downstream_hosts,
                allow_private=settings.allow_private_downstream_urls,
            )
        except SSRFError as exc:
            overhead_ms = _compute_gateway_overhead_ms(req_start)
            await _record_invocation(
                session_factory,
                req=req,
                args_sha256=args_sha256,
                args_redacted=args_redacted,
                decision="deny",
                deny_reason=f"SSRF_BLOCKED: {exc}",
                gateway_overhead_ms=overhead_ms,
                cost_micros=0,
            )
            return (
                JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content=ToolDecisionResponse(
                        decision="deny",
                        deny_reason="SSRF_BLOCKED",
                        args_sha256=args_sha256,
                        gateway_overhead_ms=overhead_ms,
                        cost_micros=0,
                    ).model_dump(mode="json"),
                ),
                "deny",
            )

    return args_sha256, args_redacted, policy_res


async def _handle_idempotency_hit(
    *,
    idem_res_outcome: ClaimOutcome,
    upstream_status: int | None,
    response_payload: dict[str, Any] | None,
    req: AuthorizeRequest,
    req_start: float,
    args_sha256: str,
    args_redacted: dict[str, Any],
    session_factory: async_sessionmaker[AsyncSession],
) -> tuple[JSONResponse, str]:
    """Record audit row and return HTTP response for REPLAY, IN_PROGRESS, or MISMATCH."""
    overhead_ms = _compute_gateway_overhead_ms(req_start)
    if idem_res_outcome is ClaimOutcome.KEY_REUSE_MISMATCH:
        await _record_invocation(
            session_factory,
            req=req,
            args_sha256=args_sha256,
            args_redacted=args_redacted,
            decision="deny",
            deny_reason="KEY_REUSE_MISMATCH",
            gateway_overhead_ms=overhead_ms,
        )
        return (
            JSONResponse(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                content=ToolDecisionResponse(
                    decision="deny",
                    deny_reason="KEY_REUSE_MISMATCH",
                    args_sha256=args_sha256,
                    gateway_overhead_ms=overhead_ms,
                ).model_dump(mode="json"),
            ),
            "deny",
        )
    if idem_res_outcome is ClaimOutcome.REPLAY:
        redacted_replay_payload = (
            redact_pii(response_payload) if response_payload is not None else None
        )
        await _record_invocation(
            session_factory,
            req=req,
            args_sha256=args_sha256,
            args_redacted=args_redacted,
            decision="replay_cached",
            upstream_status=upstream_status,
            response_payload=redacted_replay_payload,
            gateway_overhead_ms=overhead_ms,
        )
        return (
            JSONResponse(
                status_code=status.HTTP_200_OK,
                content=ToolDecisionResponse(
                    decision="replay_cached",
                    args_sha256=args_sha256,
                    upstream_status=upstream_status,
                    response_payload=response_payload,
                    gateway_overhead_ms=overhead_ms,
                ).model_dump(mode="json"),
            ),
            "replay_cached",
        )
    await _record_invocation(
        session_factory,
        req=req,
        args_sha256=args_sha256,
        args_redacted=args_redacted,
        decision="deny",
        deny_reason="IDEMPOTENCY_IN_PROGRESS",
        gateway_overhead_ms=overhead_ms,
    )
    return (
        JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content=ToolDecisionResponse(
                decision="deny",
                deny_reason="IDEMPOTENCY_IN_PROGRESS",
                args_sha256=args_sha256,
                gateway_overhead_ms=overhead_ms,
            ).model_dump(mode="json"),
            headers={"Retry-After": "1"},
        ),
        "deny",
    )


async def _release_claim_safely(
    idempotency_store: IdempotencyStore,
    *,
    tenant_id: str,
    idempotency_key: str,
    claim_token: uuid.UUID,
) -> None:
    """Release an in-progress idempotency claim, shielding against task cancellation."""
    await asyncio.shield(
        idempotency_store.release_claim(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            claim_token=claim_token,
        )
    )


@router.post("/authorize")
async def authorize_tool(req: AuthorizeRequest, request: Request) -> JSONResponse:
    """Evaluate policy, idempotency state, and Redis circuit breaker without proxying."""
    req_start = time.perf_counter()
    settings: Settings = request.app.state.settings
    session_factory: async_sessionmaker[AsyncSession] = request.app.state.sessionmaker
    circuit_breaker: CircuitBreaker = request.app.state.circuit_breaker
    idempotency_store: IdempotencyStore = request.app.state.idempotency_store
    policy_cache: PolicyCache | None = getattr(request.app.state, "policy_cache", None)

    step_a = await _run_step_a(
        req=req,
        req_start=req_start,
        session_factory=session_factory,
        settings=settings,
        policy_cache=policy_cache,
    )
    if len(step_a) == 2:
        return step_a[0]
    args_sha256, args_redacted, policy_res = step_a

    # Step C (Authorize): inspect idempotency state without acquiring a lock.
    if (
        _requires_live_write_idempotency(req.mode, policy_res.access_level)
        and req.idempotency_key is not None
    ):
        idem_res = await idempotency_store.inspect_claim(
            tenant_id=req.tenant_id,
            idempotency_key=req.idempotency_key,
            tool_name=req.tool_name,
            args_sha256=args_sha256,
        )
        if idem_res.outcome in (
            ClaimOutcome.KEY_REUSE_MISMATCH,
            ClaimOutcome.REPLAY,
            ClaimOutcome.IN_PROGRESS,
        ):
            resp, _ = await _handle_idempotency_hit(
                idem_res_outcome=idem_res.outcome,
                upstream_status=idem_res.upstream_status,
                response_payload=idem_res.response_payload,
                req=req,
                req_start=req_start,
                args_sha256=args_sha256,
                args_redacted=args_redacted,
                session_factory=session_factory,
            )
            return resp

    # Step B: atomic Redis circuit breaker (budget comes strictly from policy/settings).
    effective_max_budget = (
        policy_res.max_budget_micros
        if policy_res.max_budget_micros is not None
        else settings.default_max_budget_micros
    )
    breaker_res = await circuit_breaker.check_and_consume(
        tenant_id=req.tenant_id,
        run_id=req.run_id,
        tool_name=req.tool_name,
        access_level=policy_res.access_level,
        args=req.args,
        cost_micros=req.estimated_cost_micros,
        max_budget_micros=effective_max_budget,
        max_loop_calls=policy_res.max_calls_per_run,
        mode=req.mode.value,
    )
    if not breaker_res.allowed:
        overhead_ms = _compute_gateway_overhead_ms(req_start)
        await _record_invocation(
            session_factory,
            req=req,
            args_sha256=args_sha256,
            args_redacted=args_redacted,
            decision="circuit_open",
            deny_reason=breaker_res.reason.value,
            gateway_overhead_ms=overhead_ms,
        )
        return _breaker_rejection_response(
            breaker_res=breaker_res,
            args_sha256=args_sha256,
            overhead_ms=overhead_ms,
        )

    overhead_ms = _compute_gateway_overhead_ms(req_start)
    await _record_invocation(
        session_factory,
        req=req,
        args_sha256=args_sha256,
        args_redacted=args_redacted,
        decision="allow",
        gateway_overhead_ms=overhead_ms,
        cost_micros=req.estimated_cost_micros,
    )
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content=ToolDecisionResponse(
            decision="allow",
            args_sha256=args_sha256,
            gateway_overhead_ms=overhead_ms,
            cost_micros=req.estimated_cost_micros,
        ).model_dump(mode="json"),
    )


async def execute_tool_pipeline(
    *,
    req: ExecuteRequest,
    settings: Settings,
    session_factory: async_sessionmaker[AsyncSession],
    circuit_breaker: CircuitBreaker,
    idempotency_store: IdempotencyStore,
    http_client: httpx.AsyncClient,
    tracer_provider: TracerProvider | None = None,
    policy_cache: PolicyCache | None = None,
) -> JSONResponse:
    """Execute the full policy, SSRF, idempotency, breaker, and downstream HTTP pipeline."""
    req_start = time.perf_counter()
    tracer = get_tracer(tracer_provider)

    with tracer.start_as_current_span("agent_gate.step_a_policy") as span_a:
        span_a.set_attribute("tenant_id", req.tenant_id)
        span_a.set_attribute("tool_name", req.tool_name)
        span_a.set_attribute("mode", req.mode.value)
        step_a = await _run_step_a(
            req=req,
            req_start=req_start,
            session_factory=session_factory,
            settings=settings,
            policy_cache=policy_cache,
            downstream_url=req.downstream_url,
        )
        if len(step_a) == 2:
            resp, decision_label = step_a
            span_a.set_attribute("decision", decision_label)
            return resp
        span_a.set_attribute("decision", "allow")
        args_sha256, args_redacted, policy_res = step_a

    # Step C: Claim idempotency key in its own short committed DB transaction.
    claim_token: uuid.UUID | None = None
    if (
        _requires_live_write_idempotency(req.mode, policy_res.access_level)
        and req.idempotency_key is not None
    ):
        with tracer.start_as_current_span("agent_gate.step_c_idempotency") as span_c:
            span_c.set_attribute("tenant_id", req.tenant_id)
            span_c.set_attribute("tool_name", req.tool_name)
            span_c.set_attribute("mode", req.mode.value)
            claim_res = await idempotency_store.acquire_claim(
                tenant_id=req.tenant_id,
                idempotency_key=req.idempotency_key,
                tool_name=req.tool_name,
                args_sha256=args_sha256,
            )
            if claim_res.outcome is not ClaimOutcome.CLAIMED:
                resp, decision_label = await _handle_idempotency_hit(
                    idem_res_outcome=claim_res.outcome,
                    upstream_status=claim_res.upstream_status,
                    response_payload=claim_res.response_payload,
                    req=req,
                    req_start=req_start,
                    args_sha256=args_sha256,
                    args_redacted=args_redacted,
                    session_factory=session_factory,
                )
                span_c.set_attribute("decision", decision_label)
                return resp
            span_c.set_attribute("decision", "claimed")
            claim_token = claim_res.claim_token

    claim_resolved = False
    try:
        # Step B: Atomic Redis circuit breaker. Release claim immediately on rejection.
        effective_max_budget = (
            policy_res.max_budget_micros
            if policy_res.max_budget_micros is not None
            else settings.default_max_budget_micros
        )
        with tracer.start_as_current_span("agent_gate.step_b_circuit_breaker") as span_b:
            span_b.set_attribute("tenant_id", req.tenant_id)
            span_b.set_attribute("tool_name", req.tool_name)
            span_b.set_attribute("mode", req.mode.value)
            breaker_res = await circuit_breaker.check_and_consume(
                tenant_id=req.tenant_id,
                run_id=req.run_id,
                tool_name=req.tool_name,
                access_level=policy_res.access_level,
                args=req.args,
                cost_micros=req.estimated_cost_micros,
                max_budget_micros=effective_max_budget,
                max_loop_calls=policy_res.max_calls_per_run,
                mode=req.mode.value,
            )
            span_b.set_attribute("decision", "allow" if breaker_res.allowed else "circuit_open")

        if not breaker_res.allowed:
            if claim_token is not None and req.idempotency_key is not None:
                await _release_claim_safely(
                    idempotency_store,
                    tenant_id=req.tenant_id,
                    idempotency_key=req.idempotency_key,
                    claim_token=claim_token,
                )
                claim_resolved = True
            overhead_ms = _compute_gateway_overhead_ms(req_start)
            await _record_invocation(
                session_factory,
                req=req,
                args_sha256=args_sha256,
                args_redacted=args_redacted,
                decision="circuit_open",
                deny_reason=breaker_res.reason.value,
                gateway_overhead_ms=overhead_ms,
            )
            return _breaker_rejection_response(
                breaker_res=breaker_res,
                args_sha256=args_sha256,
                overhead_ms=overhead_ms,
            )

        # Execute downstream HTTP POST outside any DB transaction.
        headers = {"Idempotency-Key": req.idempotency_key} if req.idempotency_key else {}
        effective_timeout = (
            req.timeout_seconds
            if req.timeout_seconds is not None
            else settings.downstream_timeout_seconds
        )

        upstream_start = time.perf_counter()
        with tracer.start_as_current_span("agent_gate.downstream_http") as span_http:
            span_http.set_attribute("tenant_id", req.tenant_id)
            span_http.set_attribute("tool_name", req.tool_name)
            span_http.set_attribute("mode", req.mode.value)
            try:
                upstream_resp = await http_client.post(
                    req.downstream_url,
                    json=req.args,
                    headers=headers,
                    timeout=effective_timeout,
                )
            except httpx.TimeoutException as exc:
                span_http.set_attribute("decision", "upstream_error")
                upstream_latency_ms = (time.perf_counter() - upstream_start) * 1000.0
                # Trade-off: On timeout before receiving a response, we cannot confirm whether
                # downstream executed the mutation. Releasing the claim unblocks caller retries
                # with the same Idempotency-Key (forwarded to downstream) rather than wedging the
                # key until the 120s lease expires; callers must handle 504 with safe retries.
                if claim_token is not None and req.idempotency_key is not None:
                    await _release_claim_safely(
                        idempotency_store,
                        tenant_id=req.tenant_id,
                        idempotency_key=req.idempotency_key,
                        claim_token=claim_token,
                    )
                    claim_resolved = True
                overhead_ms = _compute_gateway_overhead_ms(req_start, upstream_latency_ms)
                await _record_invocation(
                    session_factory,
                    req=req,
                    args_sha256=args_sha256,
                    args_redacted=args_redacted,
                    decision="upstream_error",
                    deny_reason=f"UPSTREAM_TIMEOUT: {exc}",
                    gateway_overhead_ms=overhead_ms,
                    upstream_latency_ms=upstream_latency_ms,
                    cost_micros=req.estimated_cost_micros,
                )
                return JSONResponse(
                    status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                    content=ToolDecisionResponse(
                        decision="upstream_error",
                        deny_reason="UPSTREAM_TIMEOUT",
                        args_sha256=args_sha256,
                        gateway_overhead_ms=overhead_ms,
                        upstream_latency_ms=upstream_latency_ms,
                        cost_micros=req.estimated_cost_micros,
                    ).model_dump(mode="json"),
                )
            except httpx.RequestError as exc:
                span_http.set_attribute("decision", "upstream_error")
                upstream_latency_ms = (time.perf_counter() - upstream_start) * 1000.0
                # Trade-off: Release claim on transport failure prior to HTTP response so
                # callers can retry with the same Idempotency-Key rather than waiting out the lease.
                if claim_token is not None and req.idempotency_key is not None:
                    await _release_claim_safely(
                        idempotency_store,
                        tenant_id=req.tenant_id,
                        idempotency_key=req.idempotency_key,
                        claim_token=claim_token,
                    )
                    claim_resolved = True
                overhead_ms = _compute_gateway_overhead_ms(req_start, upstream_latency_ms)
                await _record_invocation(
                    session_factory,
                    req=req,
                    args_sha256=args_sha256,
                    args_redacted=args_redacted,
                    decision="upstream_error",
                    deny_reason=f"UPSTREAM_TRANSPORT_ERROR: {exc}",
                    gateway_overhead_ms=overhead_ms,
                    upstream_latency_ms=upstream_latency_ms,
                    cost_micros=req.estimated_cost_micros,
                )
                return JSONResponse(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    content=ToolDecisionResponse(
                        decision="upstream_error",
                        deny_reason="UPSTREAM_TRANSPORT_ERROR",
                        args_sha256=args_sha256,
                        gateway_overhead_ms=overhead_ms,
                        upstream_latency_ms=upstream_latency_ms,
                        cost_micros=req.estimated_cost_micros,
                    ).model_dump(mode="json"),
                )

            is_transient_error = (
                upstream_resp.status_code >= 500 or upstream_resp.status_code == 429
            )
            span_http.set_attribute(
                "decision",
                "upstream_error" if is_transient_error else "allow",
            )

        upstream_latency_ms = (time.perf_counter() - upstream_start) * 1000.0
        parsed_payload = _parse_upstream_payload(upstream_resp)
        redacted_response_payload = redact_pii(parsed_payload)

        # Transient upstream 5xx or 429 must NOT be cached as completed idempotency records.
        if upstream_resp.status_code >= 500 or upstream_resp.status_code == 429:
            if claim_token is not None and req.idempotency_key is not None:
                await _release_claim_safely(
                    idempotency_store,
                    tenant_id=req.tenant_id,
                    idempotency_key=req.idempotency_key,
                    claim_token=claim_token,
                )
                claim_resolved = True
            overhead_ms = _compute_gateway_overhead_ms(req_start, upstream_latency_ms)
            deny_reason = f"UPSTREAM_HTTP_{upstream_resp.status_code}"
            await _record_invocation(
                session_factory,
                req=req,
                args_sha256=args_sha256,
                args_redacted=args_redacted,
                decision="upstream_error",
                deny_reason=deny_reason,
                upstream_status=upstream_resp.status_code,
                response_payload=redacted_response_payload,
                gateway_overhead_ms=overhead_ms,
                upstream_latency_ms=upstream_latency_ms,
                cost_micros=req.estimated_cost_micros,
            )
            out_status = (
                status.HTTP_429_TOO_MANY_REQUESTS
                if upstream_resp.status_code == 429
                else status.HTTP_502_BAD_GATEWAY
            )
            out_headers: dict[str, str] = {}
            if upstream_resp.status_code == 429 and "Retry-After" in upstream_resp.headers:
                out_headers["Retry-After"] = upstream_resp.headers["Retry-After"]
            return JSONResponse(
                status_code=out_status,
                content=ToolDecisionResponse(
                    decision="upstream_error",
                    deny_reason=deny_reason,
                    args_sha256=args_sha256,
                    upstream_status=upstream_resp.status_code,
                    response_payload=parsed_payload,
                    gateway_overhead_ms=overhead_ms,
                    upstream_latency_ms=upstream_latency_ms,
                    cost_micros=req.estimated_cost_micros,
                ).model_dump(mode="json"),
                headers=out_headers,
            )

        if claim_token is not None and req.idempotency_key is not None:
            completed = await idempotency_store.complete_claim(
                tenant_id=req.tenant_id,
                idempotency_key=req.idempotency_key,
                claim_token=claim_token,
                upstream_status=upstream_resp.status_code,
                response_payload=parsed_payload,
            )
            claim_resolved = True
            if not completed:
                logger.warning(
                    "idempotency_lease_lost",
                    extra={
                        "tenant_id": req.tenant_id,
                        "run_id": req.run_id,
                        "tool_name": req.tool_name,
                        "idempotency_key": req.idempotency_key,
                        "claim_token": str(claim_token),
                    },
                )

        overhead_ms = _compute_gateway_overhead_ms(req_start, upstream_latency_ms)
        await _record_invocation(
            session_factory,
            req=req,
            args_sha256=args_sha256,
            args_redacted=args_redacted,
            decision="allow",
            upstream_status=upstream_resp.status_code,
            response_payload=redacted_response_payload,
            gateway_overhead_ms=overhead_ms,
            upstream_latency_ms=upstream_latency_ms,
            cost_micros=req.estimated_cost_micros,
        )

        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content=ToolDecisionResponse(
                decision="allow",
                args_sha256=args_sha256,
                upstream_status=upstream_resp.status_code,
                response_payload=parsed_payload,
                gateway_overhead_ms=overhead_ms,
                upstream_latency_ms=upstream_latency_ms,
                cost_micros=req.estimated_cost_micros,
            ).model_dump(mode="json"),
        )
    except BaseException:
        if claim_token is not None and req.idempotency_key is not None and not claim_resolved:
            await _release_claim_safely(
                idempotency_store,
                tenant_id=req.tenant_id,
                idempotency_key=req.idempotency_key,
                claim_token=claim_token,
            )
        raise


@router.post("/execute")
async def execute_tool(req: ExecuteRequest, request: Request) -> JSONResponse:
    """Enforce policy, SSRF, claim idempotency, check circuit breaker, and proxy."""
    return await execute_tool_pipeline(
        req=req,
        settings=request.app.state.settings,
        session_factory=request.app.state.sessionmaker,
        circuit_breaker=request.app.state.circuit_breaker,
        idempotency_store=request.app.state.idempotency_store,
        http_client=request.app.state.http_client,
        tracer_provider=getattr(request.app.state, "tracer_provider", None),
        policy_cache=getattr(request.app.state, "policy_cache", None),
    )
