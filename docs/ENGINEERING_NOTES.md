# agent-gate Engineering Notes

## Overview & Boundary Purpose

`agent-gate` is a standalone async Python control plane positioned at the AI agent tool / MCP execution boundary. While LLM gateways route model inference and workflow engines orchestrate durable retries, neither provides deterministic, atomic governance right before an agent mutates external systems.

`agent-gate` enforces:
- **Deterministic Tool Policies & SSRF Defense**: Deny-by-default tool registry (`tool_policies`), kill switches, RBAC access rings (`read < write < admin`), JSON Schema parameter validation, and scheme/IP/allowlist SSRF validation (`follow_redirects=False`).
- **Claim-First Write Idempotency**: Short-transaction PostgreSQL `idempotency_records` leases (`INSERT ... ON CONFLICT DO NOTHING`) prevent duplicate downstream side effects under concurrent retries.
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
  ├─ Lookup ToolPolicy via PolicyCache (5s TTL, invalidated on local PUT) or Postgres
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

## Known Limitations & Production Hardening

1. **Multi-Instance Kill-Switch Propagation**:
   `PolicyCache` invalidates `(tenant_id, tool_name)` immediately only inside the worker process that handles `PUT /v1/policies/{tenant_id}/{tool_name}`. In multi-worker or multi-replica deployments, kill switches propagate across other workers within the 5s `policy_cache_ttl_seconds` window unless backed by Redis Pub/Sub invalidation or a shared policy version check.
2. **Stale DB Connections (`db_pool_pre_ping=False`)**:
   Disabling `pool_pre_ping` removes a hot-path `SELECT 1` roundtrip per checkout, at the cost of failing requests that pick up dead sockets after a Postgres restart or idle firewall drop until `pool_recycle=1800` cycles them. Production deployments should add a transient connection-error retry on initial checkout or terminate connections through PgBouncer.
3. **SSRF DNS-Rebinding TOCTOU Window**:
   `validate_downstream_url` resolves hostnames prior to `httpx` opening the socket, leaving a time-of-check-to-time-of-use (TOCTOU) window if an attacker controls an authoritative DNS server with a 0s TTL. Full protection requires connect-time IP validation and pinning at the `httpcore` network backend layer while preserving TLS SNI.
4. **Unredacted Idempotency Cache Retention**:
   Because `idempotency_records.response_payload` stores unredacted upstream responses to serve functional replays, production deployments must run a scheduled TTL purge job (e.g., 24h retention) and enable encryption at rest or field-level encryption for sensitive response bodies.
5. **Shadow Latency Delta Scope**:
   Total `latency_delta_ms` in `ShadowDiff` is informational only because shadow `write`/`admin` tools are deterministically stubbed without hitting downstream. Always use `diff_summary.read_only_latency_delta_ms` (`shadow_read_latency_ms - live_read_latency_ms`) for apples-to-apples latency comparisons.

---

## Local `k6` Load Benchmark Results (Baseline vs. Tuned)

Measured locally on Windows using Docker `grafana/k6:latest` in a **closed-loop** `100` VU / `15s` run against a **single-worker** `uvicorn` `agent-gate` process (`ALLOW_PRIVATE_DOWNSTREAM_URLS=true`, `OTEL_ENABLED=false`) and a **single-worker** `examples/mock_agent/tool_server.py` (`delay_seconds: 0.2`) backed by local Docker Postgres 16 and Redis 7.

- **Baseline**: Default SQLAlchemy pool (`pool_size=5`, `max_overflow=10`, `pool_pre_ping=True`), uncached `_fetch_policy` DB reads, default `httpx` pool limits, access logs enabled.
- **Tuned**: `db_pool_size=30`, `db_max_overflow=30`, `db_pool_pre_ping=False`, `pool_recycle=1800`, `PolicyCache` (`5s` TTL with immediate `PUT` invalidation), `httpx.Limits(max_connections=200, max_keepalive_connections=100, keepalive_expiry=30.0)`, async `loop.getaddrinfo` + literal-IP SSRF fast-path, `--no-access-log`.

| Metric | Baseline (Before) | Tuned (After) | Result / Notes |
| --- | --- | --- | --- |
| Virtual Users (`vus`) | `100` (`15s`, closed-loop) | `100` (`15s`, closed-loop) | Saturated single-worker Windows setup |
| `http_reqs` | `585` (`35.78/s`) | `543` (`33.58/s`) | Saturated (~35 rps ceiling in both runs) |
| `http_req_failed` | `0.00%` (`0 / 585`) | `0.00%` (`0 / 543`) | `< 1%` (PASS) |
| `agent_gate_overhead_ms` min | `108.30ms` | `15.04ms` | 7.2x lower internal overhead |
| `agent_gate_overhead_ms` p50 (`med`) | `934.22ms` | `63.37ms` | 14.7x lower internal overhead |
| `agent_gate_overhead_ms` avg | `1.25s` | `102.69ms` | 12.2x lower internal overhead |
| `agent_gate_overhead_ms` p95 | `3.10s` | `354.51ms` | **FAIL (`354.51ms` vs `< 15ms` target)** |
| `agent_gate_overhead_ms` p99 | `4.39s` | `519.72ms` | 8.4x lower internal overhead |
| `http_req_duration` p50 / p95 / p99 | `2.10s` / `6.08s` / `7.27s` | `2.36s` / `7.03s` / `10.80s` | Tail rose under Windows TCP + `0.2s` mock saturation |

### Honest Assessment & Benchmark Upgrade
- The `14.7x` p50 (`934.22ms` -> `63.37ms`) and `8.7x` p95 (`3.10s` -> `354.51ms`) drop is a meaningful improvement on **internal gateway overhead**, **not** a `< 15ms` threshold pass and **not** proof of end-to-end throughput speedup: the closed-loop single-worker Windows test remained saturated around ~35 req/s with end-to-end `http_req_duration` p99 increasing from `7.27s` to `10.80s` due to synchronous per-request `tool_invocations` commits (`INSERT` + `COMMIT`) and single-process Windows Docker Desktop NAT (`host.docker.internal`) socket queueing.
- [loadtests/k6_proxy_overhead.js](../loadtests/k6_proxy_overhead.js) has been upgraded to k6's open-loop `constant-arrival-rate` executor (`RATE` default `30` req/s, `preAllocatedVUs: 40`, `maxVUs: 100`) so true sub-15ms overhead verification can be measured below saturation on multi-worker Linux (`uvicorn --workers 4`).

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
uv run uvicorn examples.mock_agent.tool_server:app --host 127.0.0.1 --port 8001 --no-access-log
$env:ALLOW_PRIVATE_DOWNSTREAM_URLS="true"; uv run uvicorn agent_gate.main:app --host 0.0.0.0 --port 8000 --no-access-log
uv run python examples/mock_agent/demo_run.py

# 5. Run Docker k6 open-loop benchmark (PowerShell)
docker run --rm -e GATEWAY_URL=http://host.docker.internal:8000 -e DOWNSTREAM_URL=http://127.0.0.1:8001 -v "${PWD}/loadtests:/scripts" grafana/k6 run /scripts/k6_proxy_overhead.js
```
