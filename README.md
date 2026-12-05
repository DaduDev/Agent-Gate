# Agent-Gate

A standalone async Python control plane at the AI agent tool / MCP execution boundary.

`agent-gate` sits between AI agents and external tool endpoints to enforce deterministic tool policies, atomic budget and loop circuit breaking, claim-first write idempotency, PII-redacted audit logging, and write-stubbed shadow canary trajectory diffing.

> See [docs/ENGINEERING_NOTES.md](docs/ENGINEERING_NOTES.md) for architecture trade-offs, execution pipeline internals, and local `k6` benchmark results.

## Key Features

- **Deterministic Policy Engine & SSRF Protection**: Deny-by-default per-tenant tool registry (`tool_policies`), instant kill switches, RBAC access rings (`read < write < admin`), JSON Schema argument validation (`jsonschema`), policy-level budget caps (`BIGINT` micro-dollars, `1_000_000 = $1.00`), and SSRF validation (`follow_redirects=False`).
- **Claim-First PostgreSQL Write Idempotency**: Short-transaction `idempotency_records` leases (`INSERT ... ON CONFLICT DO NOTHING`) prevent duplicate downstream writes under concurrent retries, handle `409 Conflict` for in-flight requests, detect `422` key-reuse mismatches, and release claims on transient `5xx`/`429`/timeout errors.
- **Atomic Redis Lua Circuit Breaker**: Single `EVALSHA` script enforcing per-tenant fixed-window micro-dollar budget caps and canonical-JSON SHA-256 loop detection (`allow_nan=False`), with `{tenant_id}` hash tags for Redis Cluster slot affinity and fail-closed outage behavior on `write`/`admin` tools.
- **Write-Stubbed Shadow Canary & Trajectory Diffing**: Bounded background `ShadowRunner` (`asyncio.Semaphore` + task cap) executes `read` tools live while deterministically stubbing `write`/`admin` tools without consuming live tenant budgets, producing `ShadowDiff` comparisons.
- **PII Redaction**: Deep-copy recursive redaction of secrets, bearer tokens, emails, phone numbers, and SSNs before persisting `args_redacted` and `response_payload` to `tool_invocations`.
- **OpenTelemetry & Thin ADK Hook**: OTLP HTTP tracing (`agent_gate.step_a_policy`, `agent_gate.step_c_idempotency`, `agent_gate.step_b_circuit_breaker`, `agent_gate.downstream_http`) and a dependency-free `AgentGateADKHook` (`before_tool_callback`) for `google/adk-python`.

## Tech Stack

- **Runtime & Package Management**: Python 3.12+, `uv`, `ruff`
- **API & Validation**: FastAPI, Uvicorn, Pydantic v2, `pydantic-settings`, `httpx`, `jsonschema`
- **Database & Migrations**: PostgreSQL 16, SQLAlchemy 2.0 async (`asyncpg`), Alembic
- **State & Tracing**: Redis 7 (Lua), OpenTelemetry SDK + OTLP HTTP, Jaeger

## Quickstart

### 1. Environment Configuration

`.env` is gitignored for local overrides; `.env.example` is tracked as the template.

```powershell
Copy-Item .env.example .env
```

On Linux/macOS:

```bash
cp .env.example .env
```

### 2. Start Local Infrastructure

```bash
docker compose up -d
```

This starts `postgres:16-alpine` (`5432`), `redis:7-alpine` (`6379`), and `jaegertracing/all-in-one:latest` (`16686` UI, `4317`/`4318` OTLP).

### 3. Install Dependencies & Apply Migrations

```bash
uv sync
uv run alembic upgrade head
```

### 4. Run the Control Plane

```bash
uv run uvicorn agent_gate.main:app --host 127.0.0.1 --port 8000
```

Verify health:

```bash
curl http://127.0.0.1:8000/healthz
```

## API Endpoints

| Method & Path | Purpose |
| --- | --- |
| `GET /healthz` | Live Postgres (`SELECT 1`) and Redis (`PING`) health check |
| `PUT /v1/policies/{tenant_id}/{tool_name}` | Upsert tool policy (`access_level`, `enabled`, `require_approval`, `max_calls_per_run`, `max_budget_micros`, `param_schema`) |
| `POST /v1/tools/authorize` | Evaluate policy, idempotency state, and Redis circuit breaker without proxying |
| `POST /v1/tools/execute` | Full policy, SSRF, claim-first idempotency, circuit breaker, and downstream HTTP proxy pipeline |
| `POST /v1/runs/{live_run_id}/shadow` | Schedule a bounded write-stubbed shadow canary run (`202 Accepted`) |
| `GET /v1/runs/{live_run_id}/diff` | Retrieve or compute tenant-isolated trajectory diff (`409` while in flight, `200` when ready) |

## Running Tests, Demo & Load Benchmarks

### Integration Test Suite (Real Docker Postgres & Redis)

```bash
uv run pytest -v
uv run ruff check .
uv run ruff format --check .
```

### End-to-End Mock Agent Demo

Start the mock downstream tool server and `agent-gate` (with private downstream URLs enabled for local testing):

```powershell
# Terminal 1: Mock tool server
uv run uvicorn examples.mock_agent.tool_server:app --host 127.0.0.1 --port 8001

# Terminal 2: agent-gate
$env:ALLOW_PRIVATE_DOWNSTREAM_URLS="true"
uv run uvicorn agent_gate.main:app --host 0.0.0.0 --port 8000

# Terminal 3: Run demo workflow (idempotency replay, loop-kill, shadow trajectory diff)
uv run python examples/mock_agent/demo_run.py
```

### Docker `k6` Load Benchmark

```powershell
docker run --rm -e GATEWAY_URL=http://host.docker.internal:8000 -e DOWNSTREAM_URL=http://127.0.0.1:8001 -v "${PWD}/loadtests:/scripts" grafana/k6 run /scripts/k6_proxy_overhead.js
```

## Repository Structure

```text
├── alembic/                  # Async Alembic migrations (0001..0003)
├── docs/                     # Engineering notes & benchmark results
├── examples/mock_agent/      # Standalone mock tool server & CLI demo
├── loadtests/                # k6 load benchmark script
├── src/agent_gate/
│   ├── api/                  # FastAPI routers (policies, authorize/execute, shadow)
│   ├── core/                 # Circuit breaker (+ Lua), policy engine, idempotency, redactor, SSRF, OTel, shadow differ
│   ├── db/                   # SQLAlchemy 2.0 async ORM models
│   ├── sdk/                  # Dependency-free AgentGateADKHook for google/adk-python
│   ├── config.py             # Pydantic v2 settings
│   └── main.py               # FastAPI lifespan & app factory
├── tests/                    # Real Postgres/Redis integration & concurrency tests
├── .env.example              # Tracked environment variable template
├── .gitignore                # Ignores local .env, .venv, caches
├── docker-compose.yml        # Local Postgres, Redis, and Jaeger
└── pyproject.toml            # uv project & ruff/pytest configuration
```
