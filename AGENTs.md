# agent-gate Engineering Rules

## Product Purpose
`agent-gate` is a standalone async Python control plane at the AI agent tool/MCP boundary. It enforces deterministic tool policies, atomic budget/loop circuit breaking, write-tool idempotency, and write-stubbed shadow canary diffing.

## Hard Technical Constraints
- Python 3.12+ managed strictly with `uv` (never `pip` or `poetry`).
- FastAPI + `asyncio` + SQLAlchemy 2.0 async (`asyncpg`) + Alembic + Redis 7 (Lua) + Pydantic v2.
- All monetary values MUST be integer micro-dollars (`BIGINT`, 1_000_000 = $1.00). Never use `float` for money.
- Never call `Base.metadata.create_all()` in application code. All schema changes go through Alembic migrations.
- Integration tests MUST run against real local Docker Postgres and Redis—never fake DBs or fakeredis. Only mock Redis inside explicit fault-injection tests (`ConnectionError`).
- Keep dependencies minimal. Use `ruff` clean formatting and strict type annotations.

## Explicit Non-Goals (Never Build Unless Asked)
- No frontend, dashboard, HTML templates, or UI of any kind.
- No LLM router or custom durable workflow engine.
- Do not implement future milestones early. Stop strictly at the requested step.