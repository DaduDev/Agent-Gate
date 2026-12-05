"""Deterministic policy engine evaluating tool requests against ToolPolicy rules."""

import time
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

import jsonschema

from agent_gate.core.circuit_breaker import AccessLevel
from agent_gate.db.models import ToolPolicy

_ACCESS_RING_RANK: dict[AccessLevel, int] = {
    AccessLevel.READ: 1,
    AccessLevel.WRITE: 2,
    AccessLevel.ADMIN: 3,
}


class ExecutionMode(StrEnum):
    """Tool invocation mode."""

    LIVE = "live"
    SHADOW = "shadow"


class PolicyDecision(StrEnum):
    """Policy engine evaluation outcomes."""

    ALLOW = "allow"
    DENY = "deny"
    STUBBED = "stubbed"
    PENDING_APPROVAL = "pending_approval"


@dataclass(frozen=True, slots=True)
class CachedPolicy:
    """Immutable in-process snapshot of a ToolPolicy row."""

    access_level: str
    enabled: bool
    require_approval: bool
    max_calls_per_run: int
    max_budget_micros: int | None
    param_schema: dict[str, Any]

    @classmethod
    def from_model(cls, policy: ToolPolicy) -> "CachedPolicy":
        """Create an immutable snapshot from a SQLAlchemy ToolPolicy ORM model."""
        return cls(
            access_level=policy.access_level,
            enabled=policy.enabled,
            require_approval=policy.require_approval,
            max_calls_per_run=policy.max_calls_per_run,
            max_budget_micros=policy.max_budget_micros,
            param_schema=dict(policy.param_schema),
        )


class PolicyCache:
    """Short-TTL in-process policy cache with immediate invalidation on writes."""

    def __init__(self, *, ttl_seconds: float = 5.0) -> None:
        self._ttl_seconds = ttl_seconds
        self._entries: dict[tuple[str, str], tuple[float, CachedPolicy | None]] = {}

    def get(self, tenant_id: str, tool_name: str) -> tuple[bool, CachedPolicy | None]:
        """Return (hit, cached_policy) if present and unexpired."""
        if self._ttl_seconds <= 0:
            return False, None
        key = (tenant_id, tool_name)
        entry = self._entries.get(key)
        if entry is None:
            return False, None
        expires_at, value = entry
        if time.monotonic() >= expires_at:
            self._entries.pop(key, None)
            return False, None
        return True, value

    def set(self, tenant_id: str, tool_name: str, value: CachedPolicy | None) -> None:
        """Store a policy snapshot (or negative miss) with monotonic TTL expiry."""
        if self._ttl_seconds <= 0:
            return
        self._entries[(tenant_id, tool_name)] = (time.monotonic() + self._ttl_seconds, value)

    def invalidate(self, tenant_id: str, tool_name: str) -> None:
        """Immediately evict (tenant_id, tool_name) on policy mutation."""
        self._entries.pop((tenant_id, tool_name), None)


@dataclass(frozen=True, slots=True)
class PolicyEvaluationResult:
    """Structured result of deterministic policy evaluation."""

    decision: PolicyDecision
    reason: str | None = None
    stub_payload: dict[str, Any] | None = None
    access_level: AccessLevel = AccessLevel.READ
    max_calls_per_run: int = 5
    max_budget_micros: int | None = None


def evaluate_policy(
    *,
    policy: ToolPolicy | CachedPolicy | None,
    tool_name: str,
    caller_role: AccessLevel | str,
    args: dict[str, Any],
    mode: ExecutionMode | str,
    idempotency_key: str | None,
) -> PolicyEvaluationResult:
    """Evaluate a tool invocation against a ToolPolicy in strict deterministic order."""
    normalized_role = AccessLevel(caller_role)
    normalized_mode = ExecutionMode(mode)

    # 1. Policy must exist (deny by default if unregistered).
    if policy is None:
        return PolicyEvaluationResult(
            decision=PolicyDecision.DENY,
            reason="POLICY_NOT_FOUND",
        )

    policy_access = AccessLevel(policy.access_level)

    # 2. Kill switch.
    if not policy.enabled:
        return PolicyEvaluationResult(
            decision=PolicyDecision.DENY,
            reason="TOOL_DISABLED",
            access_level=policy_access,
            max_calls_per_run=policy.max_calls_per_run,
        )

    # 3. Access ring check (read < write < admin).
    if _ACCESS_RING_RANK[normalized_role] < _ACCESS_RING_RANK[policy_access]:
        return PolicyEvaluationResult(
            decision=PolicyDecision.DENY,
            reason="INSUFFICIENT_PRIVILEGE",
            access_level=policy_access,
            max_calls_per_run=policy.max_calls_per_run,
        )

    # 4. Parameter validation against JSON Schema (when non-empty).
    if policy.param_schema:
        try:
            jsonschema.validate(instance=args, schema=policy.param_schema)
        except jsonschema.ValidationError as exc:
            path = f"{exc.json_path}: " if exc.json_path and exc.json_path != "$" else ""
            return PolicyEvaluationResult(
                decision=PolicyDecision.DENY,
                reason=f"INVALID_PARAMS: {path}{exc.message}",
                access_level=policy_access,
                max_calls_per_run=policy.max_calls_per_run,
            )
        except jsonschema.SchemaError as exc:
            return PolicyEvaluationResult(
                decision=PolicyDecision.DENY,
                reason=f"INVALID_PARAMS: invalid policy schema: {exc.message}",
                access_level=policy_access,
                max_calls_per_run=policy.max_calls_per_run,
            )

    # 5. Shadow-mode write/admin interception.
    if normalized_mode is ExecutionMode.SHADOW and policy_access in (
        AccessLevel.WRITE,
        AccessLevel.ADMIN,
    ):
        return PolicyEvaluationResult(
            decision=PolicyDecision.STUBBED,
            stub_payload={
                "stubbed": True,
                "tool_name": tool_name,
                "would_execute": True,
            },
            access_level=policy_access,
            max_calls_per_run=policy.max_calls_per_run,
        )

    # 6. Live approval hold.
    if normalized_mode is ExecutionMode.LIVE and policy.require_approval:
        return PolicyEvaluationResult(
            decision=PolicyDecision.PENDING_APPROVAL,
            reason="APPROVAL_REQUIRED",
            access_level=policy_access,
            max_calls_per_run=policy.max_calls_per_run,
        )

    # 7. Write/admin idempotency requirement in live mode.
    if (
        normalized_mode is ExecutionMode.LIVE
        and policy_access in (AccessLevel.WRITE, AccessLevel.ADMIN)
        and (idempotency_key is None or not idempotency_key.strip())
    ):
        return PolicyEvaluationResult(
            decision=PolicyDecision.DENY,
            reason="MISSING_IDEMPOTENCY_KEY",
            access_level=policy_access,
            max_calls_per_run=policy.max_calls_per_run,
        )

    return PolicyEvaluationResult(
        decision=PolicyDecision.ALLOW,
        access_level=policy_access,
        max_calls_per_run=policy.max_calls_per_run,
        max_budget_micros=policy.max_budget_micros,
    )
