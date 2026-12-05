# agent-gate Engineering Notes

## Overview & Boundary Purpose

`agent-gate` is a standalone async Python control plane positioned at the AI agent tool / MCP execution boundary. While LLM gateways route model inference and workflow engines orchestrate durable retries, neither provides deterministic, atomic governance right before an agent mutates external systems.

`agent-gate` enforces:
- **Deterministic Tool Policies & SSRF Defense**: Deny-by-default tool registry (`tool_policies`), kill switches, RBAC access rings (`read < write < admin`), JSON Schema parameter validation, and scheme/IP/allowlist SSRF validation (`follow_redirects=False`).
- **Claim-First Write Idempotency**: Short-transaction PostgreSQL `idempotency_records` leases (`INSERT ... ON CONFLICT DO NOTHING`) preventing duplicate downstream side effects under concurrent retries.
- **Atomic Budget & Loop Circuit Breaking**: Single-roundtrip Redis Lua (`EVALSHA`) enforcing per-tenant fixed-window micro-dollar caps and canonical-JSON SHA-256 loop detection.
- **Write-Stubbed Shadow Canary & Trajectory Diffing**: Bounded background canary execution (`ShadowRunner`) that runs `read` tools live while deterministically stubbing `write`/`admin` tools, persisting `ShadowDiff` comparisons against live runs.
- **OpenTelemetry Tracing**: Non-PII child spans (`agent_gate.step_a_policy`, `agent_gate.step_c_idempotency`, `agent_gate.step_b_circuit_breaker`, `agent_gate.downstream_http`) exported via OTLP HTTP to Jaeger.

### Explicit Non-Goals (Complementary Architecture)
- **Not an LLM Router (complements LiteLLM)**: `agent-gate` does not proxy prompts, select model providers, or manage token streaming. It governs the *tool calls* emitted after model inference.
- **Not a Durable Workflow Engine (complements Temporal)**: `agent-gate` does not maintain multi-day workflow state machines or replay entire agent graphs. It acts as an inline, stateless-per-request guardrail and idempotency barrier that Temporal activities or ADK callbacks (`AgentGateADKHook`) call at tool boundaries.
- **No Frontend / UI**: All configuration and telemetry are exposed strictly via versioned HTTP/JSON APIs and OTLP spans.

---

## Request Execution Pipeline (`POST /v1/tools/execute`)

```text
Caller Request
  │
  ▼
[Step A: Policy, Schema, Redaction & SSRF]
  ├─ Canonicalize args (allow_nan=False) → SHA-256 (422 on NaN/Infinity)
  ├─ Deep-copy PII redaction for audit log (never mutates execution args)
  ├─ Lookup ToolPolicy (deny POLICY_NOT_FOUND / TOOL_DISABLED / INSUFFICIENT_PRIVILEGE / INVALID_PARAMS)
  ├─ Shadow write interception (stubbed) or live approval hold (pending_approval)
  └─ Validate downstream_url scheme, allowlist, & resolved IPs (403 SSRF_BLOCKED)
  │
  ▼
[Step C: Postgres Claim-First Idempotency (live write/admin only)]
  ├─ INSERT ... ON CONFLICT DO NOTHING (committed immediately; never held across HTTP)
  ├─ Completed + matching args_sha256 → 200 replay_cached (0 Redis/downstream calls)
  ├─ Different args_sha256 or tool_name → 422 KEY_REUSE_MISMATCH
  └─ Active in_progress lease → 409 Conflict (Retry-After: 1); stale lease → atomic takeover
  │
  ▼
[Step B: Atomic Redis Lua Circuit Breaker]
  ├─ Single EVALSHA checks BOTH fixed-window tenant budget AND (run_id, tool_name, args_sha256) loop count
  ├─ Atomicity invariant: rejected call mutates NEITHER counter
  └─ On rejection or unexpected exception → immediately release_claim(), return 429/503
  │
  ▼
[Downstream HTTP POST (follow_redirects=False)]
  ├─ Forwards Idempotency-Key header outside any DB transaction
  ├─ Timeout (504) / Transport Error (502) / Transient 5xx or 429 → release_claim(), audit upstream_error
  └─ Success (< 500 and != 429) → complete_claim() guarded by claim_token
  │
  ▼
[Append-Only Audit (tool_invocations)]
  └─ Stores args_redacted + redact_pii(response_payload) + gateway_overhead_ms
```

---

## Key Engineering Trade-Offs

1. **Integer Micro-Dollars (`BIGINT`, `1_000_000 = $1.00`)**:
   All cost accounting (`cost_micros`, `max_budget_micros`, `live_cost_micros`, `shadow_cost_micros`) uses exact 64-bit integers in PostgreSQL and Redis `INCRBY`. Floating-point rounding drift is impossible.
2. **`{tenant_id}` Redis Cluster Hash Tags & Shadow Isolation**:
   Live keys use `ag:{tenant_id}:budget` and `ag:{tenant_id}:loop:{run_id}:{tool_name}:{args_sha256}`; shadow keys use `ag:{tenant_id}:shadow:budget` and `ag:{tenant_id}:shadow:loop:...`. Hashing on `{tenant_id}` guarantees single-slot affinity in Redis Cluster for the multi-key Lua script while isolating shadow canary spending from live production caps.
3. **Fail-Closed Writes vs. Configurable Fail-Open Reads**:
   On Redis availability errors (`ConnectionError`, `TimeoutError`, `BusyLoadingError`), `write` and `admin` tools always fail closed (`503 CIRCUIT_OPEN`) to prevent unbounded side effects. `read` tools honor `breaker_fail_open_reads` (default `true`). Programming/Lua `ResponseError` exceptions are never swallowed.
4. **Unredacted Idempotency Cache vs. Redacted Audit Log**:
   Downstream payloads stored in `tool_invocations.response_payload` are scrubbed through `redact_pii()` before insertion so analytics/audit queries never expose raw credentials or emails. Meanwhile, `idempotency_records.response_payload` stores the exact upstream JSON payload so `replay_cached` responses remain byte-for-byte functional for callers.
5. **Transport Failure & Lease Trade-Off**:
   On an upstream timeout (`504`) or transport error (`502`) before receiving an HTTP response, `agent-gate` releases the `in_progress` claim rather than wedging the key for the 120s lease TTL, forwarding `Idempotency-Key` to downstream on retry.
6. **Bounded Shadow Queue Shedding**:
   `ShadowRunner` bounds concurrent execution with an `asyncio.Semaphore` (`shadow_max_concurrency=10`) and caps queued tasks (`shadow_max_pending_tasks=100`), shedding excess shadow scheduling requests with `503 SHADOW_QUEUE_FULL` (`Retry-After: 1`) so canary traffic cannot starve live requests.

---

## Local `k6` Load Benchmark Results (Before vs. After Tuning)

Measured locally on Windows using Docker `grafana/k6:latest` (`100` VUs, `15s`) against a **single-worker** `uvicorn` `agent-gate` process (`ALLOW_PRIVATE_DOWNSTREAM_URLS=true`, `OTEL_ENABLED=false`) and a **single-worker** `examples/mock_agent/tool_server.py` (`delay_seconds: 0.2`) backed by local Docker Postgres 16 and Redis 7.

- **Baseline**: Default SQLAlchemy pool (`pool_size=5`, `max_overflow=10`, `pool_pre_ping=True`), uncached `_fetch_policy` DB reads, default `httpx` pool limits, access logs enabled.
- **Tuned**: `db_pool_size=30`, `db_max_overflow=30`, `db_pool_pre_ping=False`, `pool_recycle=1800`, `PolicyCache` (`5s` TTL with immediate `PUT` invalidation), `httpx.Limits(max_connections=200, max_keepalive_connections=100, keepalive_expiry=30.0)`, async `loop.getaddrinfo` + literal-IP SSRF fast-path, `--no-access-log`.

| Metric | Baseline (Before) | Tuned (After) | Change / Target |
| --- | --- | --- | --- |
| Virtual Users (`vus`) | `100` (`15s`) | `100` (`15s`) | — |
| `http_reqs` | `585` (`35.78/s`) | `543` (`33.58/s`) | Single-worker Windows bridge |
| `http_req_failed` | `0.00%` (`0 / 585`) | `0.00%` (`0 / 543`) | `< 1%` (PASS) |
| `agent_gate_overhead_ms` min | `108.30ms` | `15.04ms` | **7.2x faster** |
| `agent_gate_overhead_ms` p50 (`med`) | `934.22ms` | `63.37ms` | **14.7x faster** |
| `agent_gate_overhead_ms` avg | `1.25s` | `102.69ms` | **12.2x faster** |
| `agent_gate_overhead_ms` p95 | `3.10s` | `354.51ms` | **8.7x faster** (target `< 15ms` crossed) |
| `agent_gate_overhead_ms` p99 | `4.39s` | `519.72ms` | **8.4x faster** |
| `http_req_duration` p50 / p95 / p99 | `2.10s` / `6.08s` / `7.27s` | `2.36s` / `7.03s` / `10.80s` | Mock `0.2s` + single-worker TCP queue |

### Remaining Bottleneck & Production Mitigation
- Tuning the DB pool, eliminating `pool_pre_ping`, adding `PolicyCache`, and raising `httpx.Limits` cut `agent_gate_overhead_ms` p50 by **14.7x** (`934.22ms` -> `63.37ms`) and p95 by **8.7x** (`3.10s` -> `354.51ms`) with `0.00%` errors.
- Remaining latency at 100 concurrent VUs on a single Windows worker comes from:
  1. Synchronous per-request PostgreSQL `INSERT` + `COMMIT` in `_record_invocation` against Docker Postgres fsync.
  2. Single-process Python event-loop + Windows Docker Desktop NAT (`host.docker.internal`) socket scheduling across 100 simultaneous connections.
- **Production path to `< 15ms` p95**: run multi-worker `uvicorn --workers N` behind Linux containers and async-buffer / batch non-critical `tool_invocations` audit inserts instead of committing synchronously on the hot path.

---

## Local Run Commands

```powershell
# 1. Start Postgres 16, Redis 7, and Jaeger
docker compose up -d

# 2. Apply Alembic migrations
uv run alembic upgrade head

# 3. Run full integration test suite against real Docker Postgres & Redis
uv run pytest -v

# 4. Run end-to-end live demo (requires mock tool server + agent-gate running)
uv run uvicorn examples.mock_agent.tool_server:app --host 127.0.0.1 --port 8001
$env:ALLOW_PRIVATE_DOWNSTREAM_URLS="true"; uv run uvicorn agent_gate.main:app --host 0.0.0.0 --port 8000
uv run python examples/mock_agent/demo_run.py

# 5. Run Docker k6 load benchmark (PowerShell)
docker run --rm -e GATEWAY_URL=http://host.docker.internal:8000 -e DOWNSTREAM_URL=http://127.0.0.1:8001 -v "${PWD}/loadtests:/scripts" grafana/k6 run /scripts/k6_proxy_overhead.js
```
