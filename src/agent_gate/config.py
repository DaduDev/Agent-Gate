"""Application configuration powered by Pydantic v2 settings."""

from functools import lru_cache
from typing import Annotated

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration for agent-gate."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    database_url: str = "postgresql+asyncpg://agent_gate:agent_gate@127.0.0.1:5432/agent_gate"
    db_pool_size: int = 30
    db_max_overflow: int = 30
    db_pool_pre_ping: bool = False
    db_pool_recycle: int = 1800
    redis_url: str = "redis://127.0.0.1:6379/0"
    redis_socket_connect_timeout: float = 0.2
    redis_socket_timeout: float = 0.2
    breaker_fail_open_reads: bool = True
    default_max_budget_micros: int = 1_000_000
    policy_cache_ttl_seconds: float = 5.0
    idempotency_lease_ttl_seconds: int = 120
    downstream_timeout_seconds: float = 10.0
    allowed_downstream_hosts: Annotated[list[str], NoDecode] = Field(default_factory=list)
    allow_private_downstream_urls: bool = False
    otel_enabled: bool = False
    otel_exporter_otlp_endpoint: str = "http://127.0.0.1:4318/v1/traces"
    shadow_max_concurrency: int = 10
    shadow_max_pending_tasks: int = 100
    log_level: str = "INFO"

    @field_validator("allowed_downstream_hosts", mode="before")
    @classmethod
    def _parse_allowed_hosts(cls, value: object) -> list[str]:
        """Parse comma-separated hostnames or a list of hostnames."""
        if value is None or value == "":
            return []
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        raise ValueError("allowed_downstream_hosts must be a list or comma-separated string")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
