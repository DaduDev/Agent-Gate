"""End-to-end CLI demo against a running agent-gate and mock tool_server."""

import argparse
import asyncio
import json
import uuid

import httpx


async def run_demo(gateway_url: str, tool_server_url: str) -> None:
    """Register policies, run live workflow, trigger loop-kill + shadow diff."""
    tenant_id = f"demo-tenant-{uuid.uuid4().hex[:8]}"
    live_run_id = f"demo-live-{uuid.uuid4().hex[:8]}"

    async with httpx.AsyncClient(base_url=gateway_url, timeout=15.0) as client:
        # 1. Register policies
        await client.put(
            f"/v1/policies/{tenant_id}/read_metrics",
            json={"access_level": "read", "enabled": True, "max_calls_per_run": 10},
        )
        await client.put(
            f"/v1/policies/{tenant_id}/apply_mutation",
            json={"access_level": "write", "enabled": True, "max_calls_per_run": 5},
        )
        await client.put(
            f"/v1/policies/{tenant_id}/flaky_tool",
            json={"access_level": "read", "enabled": True, "max_calls_per_run": 2},
        )

        # 2. Live read + idempotent write replay
        read_resp = await client.post(
            "/v1/tools/execute",
            json={
                "tenant_id": tenant_id,
                "run_id": live_run_id,
                "step_index": 0,
                "tool_name": "read_metrics",
                "caller_role": "write",
                "args": {"window": "5m", "service": "billing"},
                "mode": "live",
                "estimated_cost_micros": 10_000,
                "downstream_url": f"{tool_server_url}/tools/read_metrics",
            },
        )
        print("Live read:", read_resp.status_code, read_resp.json()["decision"])

        idem_key = f"demo-idem-{uuid.uuid4().hex[:8]}"
        write_payload = {
            "tenant_id": tenant_id,
            "run_id": live_run_id,
            "step_index": 1,
            "tool_name": "apply_mutation",
            "caller_role": "write",
            "args": {"action": "scale", "replicas": 3},
            "mode": "live",
            "idempotency_key": idem_key,
            "estimated_cost_micros": 25_000,
            "downstream_url": f"{tool_server_url}/tools/apply_mutation",
        }
        w1 = await client.post("/v1/tools/execute", json=write_payload)
        w2 = await client.post("/v1/tools/execute", json=write_payload)
        print(
            "Write 1:",
            w1.status_code,
            w1.json()["decision"],
            "count=",
            w1.json()["response_payload"]["execution_count"],
        )
        print(
            "Write 2 (idempotent replay):",
            w2.status_code,
            w2.json()["decision"],
            "count=",
            w2.json()["response_payload"]["execution_count"],
        )

        # 3. Loop detection demo on repeated identical flaky_tool calls
        loop_run_id = f"demo-loop-{uuid.uuid4().hex[:8]}"
        for step in range(3):
            flaky = await client.post(
                "/v1/tools/execute",
                json={
                    "tenant_id": tenant_id,
                    "run_id": loop_run_id,
                    "step_index": step,
                    "tool_name": "flaky_tool",
                    "caller_role": "read",
                    "args": {"key": loop_run_id, "fail_times": 5},
                    "mode": "live",
                    "downstream_url": f"{tool_server_url}/tools/flaky_tool",
                },
            )
            print(f"Flaky attempt {step + 1}:", flaky.status_code, flaky.json()["decision"])

        # 4. Write-stubbed shadow canary + trajectory diff
        sched = await client.post(
            f"/v1/runs/{live_run_id}/shadow",
            json={
                "tenant_id": tenant_id,
                "candidate_version": "v2.0.0-canary",
                "steps": [
                    {
                        "tool_name": "read_metrics",
                        "caller_role": "write",
                        "args": {"window": "15m", "service": "billing"},
                        "downstream_url": f"{tool_server_url}/tools/read_metrics",
                        "estimated_cost_micros": 10_000,
                    },
                    {
                        "tool_name": "apply_mutation",
                        "caller_role": "write",
                        "args": {"action": "scale", "replicas": 3},
                        "downstream_url": f"{tool_server_url}/tools/apply_mutation",
                        "estimated_cost_micros": 25_000,
                    },
                ],
            },
        )
        shadow_run_id = sched.json()["shadow_run_id"]

        for _ in range(50):
            diff = await client.get(
                f"/v1/runs/{live_run_id}/diff",
                params={"tenant_id": tenant_id, "shadow_run_id": shadow_run_id},
            )
            if diff.status_code == 200:
                print("Shadow Trajectory Diff:")
                print(json.dumps(diff.json(), indent=2))
                return
            await asyncio.sleep(0.05)

        raise RuntimeError("Timed out waiting for shadow trajectory diff")


def main() -> None:
    """Parse CLI arguments and execute the agent-gate demo workflow."""
    parser = argparse.ArgumentParser(description="Run agent-gate end-to-end demo")
    parser.add_argument("--gateway-url", default="http://127.0.0.1:8000")
    parser.add_argument("--tool-server-url", default="http://127.0.0.1:8001")
    args = parser.parse_args()
    asyncio.run(run_demo(args.gateway_url, args.tool_server_url))


if __name__ == "__main__":
    main()
