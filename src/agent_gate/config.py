"""Application configuration powered by Pydantic v2 settings."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration for agent-gate."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    database_url: str = "postgresql+asyncpg://agent_gate:agent_gate@127.0.0.1:5432/agent_gate"
    redis_url: str = "redis://127.0.0.1:6379/0"
    redis_socket_connect_timeout: float = 0.2
    redis_socket_timeout: float = 0.2
    breaker_fail_open_reads: bool = True
    log_level: str = "INFO"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
