"""Claim-first PostgreSQL idempotency store with lease expiry and token guards."""

import uuid
from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum
from typing import Any

from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agent_gate.db.models import IdempotencyRecord

DEFAULT_LEASE_TTL_SECONDS = 120


class ClaimOutcome(StrEnum):
    """Result of acquiring or inspecting an idempotency key."""

    CLAIMED = "CLAIMED"
    REPLAY = "REPLAY"
    IN_PROGRESS = "IN_PROGRESS"
    KEY_REUSE_MISMATCH = "KEY_REUSE_MISMATCH"
    AVAILABLE = "AVAILABLE"


@dataclass(frozen=True, slots=True)
class IdempotencyResult:
    """Outcome payload returned by IdempotencyStore."""

    outcome: ClaimOutcome
    claim_token: uuid.UUID | None = None
    upstream_status: int | None = None
    response_payload: dict[str, Any] | None = None


class IdempotencyStore:
    """Manages short-transaction claim-first idempotency records in PostgreSQL."""

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        *,
        lease_ttl_seconds: int = DEFAULT_LEASE_TTL_SECONDS,
    ) -> None:
        if lease_ttl_seconds <= 0:
            raise ValueError("lease_ttl_seconds must be positive")
        self._sessionmaker = sessionmaker
        self._lease_ttl_seconds = lease_ttl_seconds

    async def inspect_claim(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        tool_name: str,
        args_sha256: str,
    ) -> IdempotencyResult:
        """Inspect existing idempotency state without acquiring a lock."""
        async with self._sessionmaker() as session:
            stmt = select(IdempotencyRecord, func.now().label("db_now")).where(
                IdempotencyRecord.tenant_id == tenant_id,
                IdempotencyRecord.idempotency_key == idempotency_key,
            )
            row = (await session.execute(stmt)).first()
            if row is None:
                return IdempotencyResult(outcome=ClaimOutcome.AVAILABLE)

            record: IdempotencyRecord = row[0]
            db_now = row[1]

            if record.args_sha256 != args_sha256 or record.tool_name != tool_name:
                return IdempotencyResult(outcome=ClaimOutcome.KEY_REUSE_MISMATCH)

            if record.status == "completed":
                return IdempotencyResult(
                    outcome=ClaimOutcome.REPLAY,
                    upstream_status=record.upstream_status,
                    response_payload=record.response_payload,
                )

            cutoff = db_now - timedelta(seconds=self._lease_ttl_seconds)
            if record.locked_at < cutoff:
                return IdempotencyResult(outcome=ClaimOutcome.AVAILABLE)

            return IdempotencyResult(outcome=ClaimOutcome.IN_PROGRESS)

    async def acquire_claim(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        tool_name: str,
        args_sha256: str,
    ) -> IdempotencyResult:
        """Atomically claim an idempotency key or return replay/in-progress/mismatch."""
        for _attempt in range(3):
            candidate_token = uuid.uuid4()
            async with self._sessionmaker() as session, session.begin():
                insert_stmt = (
                    pg_insert(IdempotencyRecord)
                    .values(
                        id=uuid.uuid4(),
                        tenant_id=tenant_id,
                        idempotency_key=idempotency_key,
                        tool_name=tool_name,
                        args_sha256=args_sha256,
                        status="in_progress",
                        claim_token=candidate_token,
                        locked_at=func.now(),
                    )
                    .on_conflict_do_nothing(index_elements=["tenant_id", "idempotency_key"])
                    .returning(IdempotencyRecord.claim_token)
                )
                claimed_token = (await session.execute(insert_stmt)).scalar_one_or_none()
                if claimed_token is not None:
                    return IdempotencyResult(
                        outcome=ClaimOutcome.CLAIMED,
                        claim_token=claimed_token,
                    )

                select_stmt = select(IdempotencyRecord, func.now().label("db_now")).where(
                    IdempotencyRecord.tenant_id == tenant_id,
                    IdempotencyRecord.idempotency_key == idempotency_key,
                )
                row = (await session.execute(select_stmt)).first()
                if row is None:
                    # Racing owner released the claim before we read; retry insert.
                    continue

                record: IdempotencyRecord = row[0]
                db_now = row[1]

                if record.args_sha256 != args_sha256 or record.tool_name != tool_name:
                    return IdempotencyResult(outcome=ClaimOutcome.KEY_REUSE_MISMATCH)

                if record.status == "completed":
                    return IdempotencyResult(
                        outcome=ClaimOutcome.REPLAY,
                        upstream_status=record.upstream_status,
                        response_payload=record.response_payload,
                    )

                cutoff = db_now - timedelta(seconds=self._lease_ttl_seconds)
                if record.locked_at >= cutoff:
                    return IdempotencyResult(outcome=ClaimOutcome.IN_PROGRESS)

                # Stale in_progress lease: atomically take over if still stale.
                takeover_stmt = (
                    update(IdempotencyRecord)
                    .where(
                        IdempotencyRecord.tenant_id == tenant_id,
                        IdempotencyRecord.idempotency_key == idempotency_key,
                        IdempotencyRecord.status == "in_progress",
                        IdempotencyRecord.locked_at < cutoff,
                    )
                    .values(
                        claim_token=candidate_token,
                        locked_at=func.now(),
                        updated_at=func.now(),
                    )
                    .returning(IdempotencyRecord.claim_token)
                )
                taken_token = (await session.execute(takeover_stmt)).scalar_one_or_none()
                if taken_token is not None:
                    return IdempotencyResult(
                        outcome=ClaimOutcome.CLAIMED,
                        claim_token=taken_token,
                    )

                # Another worker completed or took over the stale lease concurrently; loop once.
                continue

        return IdempotencyResult(outcome=ClaimOutcome.IN_PROGRESS)

    async def complete_claim(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        claim_token: uuid.UUID,
        upstream_status: int,
        response_payload: dict[str, Any] | None,
    ) -> bool:
        """Finalize an in-progress claim with the upstream response, guarded by claim_token."""
        async with self._sessionmaker() as session, session.begin():
            stmt = (
                update(IdempotencyRecord)
                .where(
                    IdempotencyRecord.tenant_id == tenant_id,
                    IdempotencyRecord.idempotency_key == idempotency_key,
                    IdempotencyRecord.claim_token == claim_token,
                    IdempotencyRecord.status == "in_progress",
                )
                .values(
                    status="completed",
                    upstream_status=upstream_status,
                    response_payload=response_payload,
                    updated_at=func.now(),
                )
                .returning(IdempotencyRecord.id)
            )
            updated_id = (await session.execute(stmt)).scalar_one_or_none()
            return updated_id is not None

    async def release_claim(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        claim_token: uuid.UUID,
    ) -> bool:
        """Delete an in-progress claim on rejection or transport failure, guarded by token."""
        async with self._sessionmaker() as session, session.begin():
            stmt = (
                delete(IdempotencyRecord)
                .where(
                    IdempotencyRecord.tenant_id == tenant_id,
                    IdempotencyRecord.idempotency_key == idempotency_key,
                    IdempotencyRecord.claim_token == claim_token,
                    IdempotencyRecord.status == "in_progress",
                )
                .returning(IdempotencyRecord.id)
            )
            deleted_id = (await session.execute(stmt)).scalar_one_or_none()
            return deleted_id is not None
