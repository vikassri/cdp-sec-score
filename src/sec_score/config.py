"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Literal

from sec_score import __version__

LogFormat = Literal["text", "json"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, *, minimum: int | None = None) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    if minimum is not None:
        return max(minimum, value)
    return value


def _env_log_level(name: str, default: LogLevel = "INFO") -> LogLevel:
    raw = os.environ.get(name, default).strip().upper()
    if raw in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        return raw  # type: ignore[return-value]
    return default


@dataclass(frozen=True)
class Settings:
    """Runtime settings for CLI and API services."""

    app_name: str = "Cloudera Security Check"
    version: str = __version__
    environment: str = field(default_factory=lambda: os.environ.get("SEC_SCORE_ENV", "development").strip() or "development")

    # API server
    api_host: str = field(default_factory=lambda: os.environ.get("SEC_SCORE_API_HOST", "0.0.0.0").strip() or "0.0.0.0")
    api_port: int = field(default_factory=lambda: _env_int("SEC_SCORE_API_PORT", 8765))
    api_reload: bool = field(default_factory=lambda: _env_bool("SEC_SCORE_API_RELOAD"))
    api_workers: int = field(default_factory=lambda: _env_int("SEC_SCORE_API_WORKERS", 1, minimum=1))
    report_ttl_seconds: int = field(default_factory=lambda: _env_int("SEC_SCORE_REPORT_TTL_SECONDS", 3600, minimum=60))
    cors_origins: tuple[str, ...] = field(default_factory=lambda: _parse_cors_origins())

    # Logging
    log_level: LogLevel = field(default_factory=lambda: _env_log_level("SEC_SCORE_LOG_LEVEL"))
    log_format: LogFormat = field(default_factory=lambda: _parse_log_format())

    # CM defaults (optional; credentials still supplied per request)
    cm_api_version: str = field(
        default_factory=lambda: os.environ.get("SEC_SCORE_CM_API_VERSION", "v57").strip() or "v57"
    )
    cm_request_timeout_sec: float = field(
        default_factory=lambda: float(_env_int("SEC_SCORE_CM_TIMEOUT_SEC", 300, minimum=30))
    )

    @property
    def is_production(self) -> bool:
        return self.environment.lower() in {"production", "prod"}


def _parse_cors_origins() -> tuple[str, ...]:
    raw = os.environ.get("SEC_SCORE_CORS_ORIGINS", "*").strip()
    if not raw or raw == "*":
        return ("*",)
    return tuple(origin.strip() for origin in raw.split(",") if origin.strip())


def _parse_log_format() -> LogFormat:
    raw = os.environ.get("SEC_SCORE_LOG_FORMAT", "text").strip().lower()
    return "json" if raw == "json" else "text"


def get_settings() -> Settings:
    return Settings()
