"""Thin, dependency-free google/adk-python before_tool_callback hook."""

from collections.abc import MutableMapping
from types import TracebackType
from typing import Any, Protocol, Self

import httpx


class BaseToolProtocol(Protocol):
    """Duck-typed protocol matching ADK's BaseTool surface."""

    name: str


class ToolContextProtocol(Protocol):
    """Duck-typed protocol matching ADK's ToolContext surface."""

    state: MutableMapping[str, Any]


class AgentGateADKHook:
    """Async ADK before_tool_callback adapter enforcing agent-gate /v1/tools/authorize."""

    def __init__(
        self,
        *,
        gateway_url: str = "http://127.0.0.1:8000",
        tenant_id: str = "default",
        caller_role: str = "read",
        mode: str = "live",
        estimated_cost_micros: int = 0,
        timeout_seconds: float = 5.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._tenant_id = tenant_id
        self._caller_role = caller_role
        self._mode = mode
        self._estimated_cost_micros = estimated_cost_micros
        self._owns_client = http_client is None
        self._client = (
            http_client
            if http_client is not None
            else httpx.AsyncClient(base_url=gateway_url, timeout=timeout_seconds)
        )

    async def __aenter__(self) -> Self:
        """Enter async context manager."""
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Close owned HTTP client on exit."""
        await self.aclose()

    async def aclose(self) -> None:
        """Close the HTTP client if owned by this hook."""
        if self._owns_client:
            await self._client.aclose()

    async def before_tool_callback(
        self,
        tool: BaseToolProtocol,
        args: dict[str, Any],
        tool_context: ToolContextProtocol,
    ) -> dict[str, Any] | None:
        """Authorize tool execution via agent-gate; return None to proceed or dict to halt."""
        state = tool_context.state
        tenant_id = str(state.get("tenant_id", self._tenant_id))
        run_id = str(
            state.get("run_id") or getattr(tool_context, "invocation_id", None) or "adk-run"
        )

        if "step_index" in state:
            step_index = int(state["step_index"])
        else:
            step_index = int(state.get("_agent_gate_step_index", 0))
            state["_agent_gate_step_index"] = step_index + 1

        payload = {
            "tenant_id": tenant_id,
            "run_id": run_id,
            "step_index": step_index,
            "tool_name": tool.name,
            "caller_role": str(state.get("caller_role", self._caller_role)),
            "args": args,
            "mode": str(state.get("mode", self._mode)),
            "idempotency_key": state.get("idempotency_key"),
            "estimated_cost_micros": int(
                state.get("estimated_cost_micros", self._estimated_cost_micros)
            ),
        }

        resp = await self._client.post("/v1/tools/authorize", json=payload)
        data = resp.json()
        decision = data.get("decision")

        if decision == "allow" and resp.status_code == 200:
            return None

        if decision in ("stubbed", "replay_cached"):
            cached_or_stub = data.get("response_payload")
            if isinstance(cached_or_stub, dict):
                return dict(cached_or_stub)
            return {"decision": decision, "response_payload": cached_or_stub}

        return {
            "decision": decision,
            "deny_reason": data.get("deny_reason"),
            "status_code": resp.status_code,
            "args_sha256": data.get("args_sha256"),
        }
