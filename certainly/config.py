"""Application configuration.

All settings can be provided via environment variables (optionally prefixed
with ``CERTAINLY_``) or via a ``.env`` file. This keeps deployment simple:
a single container reads its whole configuration from the environment.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Annotated, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration for Certainly.

    Every value has a sensible default so the app runs out of the box, but
    each one can be overridden through the environment or a config file.
    """

    model_config = SettingsConfigDict(
        env_prefix="CERTAINLY_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- Web / API ---------------------------------------------------------
    host: str = Field(default="0.0.0.0", description="Bind address for the API server.")
    port: int = Field(default=8000, description="Port for the API server.")
    # NoDecode: hand the raw env string to _split_origins instead of letting
    # pydantic-settings JSON-decode it (which fails on "" and on "a,b").
    cors_allow_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description=(
            "Cross-origin origins allowed to call the API from a browser. "
            "Empty by default: the bundled UI is same-origin, so no CORS access "
            "is granted unless you explicitly configure it (e.g. '*' or a list). "
            "Keeping this closed avoids turning an unauthenticated deployment "
            "into an open scanning relay driven from a victim's browser."
        ),
    )

    public_base_url: str = Field(
        default="",
        description=(
            "Absolute base URL this deployment is reached at, e.g. "
            "'https://certainly.zollo.net'. Used to build absolute status/result/"
            "share links in contexts without an HTTP request to derive them from "
            "(such as the MCP server). Empty produces root-relative paths."
        ),
    )

    # --- MCP server --------------------------------------------------------
    mcp_transport: Literal["stdio", "streamable-http"] = Field(
        default="stdio",
        description=(
            "Transport for 'python -m certainly.mcp_server': 'stdio' (default, for "
            "local clients) or 'streamable-http' (for an HTTP endpoint). Validated "
            "at config load, so a bad value fails fast rather than inside the SDK."
        ),
    )
    mcp_host: str = Field(
        default="127.0.0.1",
        description=(
            "Bind address for the MCP server over an HTTP transport. Defaults to "
            "loopback: the MCP tools are unauthenticated (like the REST API), so "
            "binding externally is an explicit opt-in. Set '0.0.0.0' to serve it "
            "in a container behind an ingress/proxy."
        ),
    )
    mcp_port: int = Field(
        default=8900,
        description="Port for the MCP server over an HTTP transport.",
    )
    mcp_path: str = Field(
        default="/mcp",
        description="HTTP path the streamable-http MCP endpoint is served at.",
    )
    mcp_stateless_http: bool = Field(
        default=True,
        description=(
            "Run the HTTP MCP transport statelessly (no per-session state kept "
            "between requests). Suits horizontally scaled, load-balanced deploys."
        ),
    )

    # --- Scan limits -------------------------------------------------------
    max_targets_per_request: int = Field(
        default=10,
        ge=1,
        le=100,
        description="Maximum number of hosts a single scan request may contain.",
    )
    scan_concurrency: int = Field(
        default=10,
        ge=1,
        le=100,
        description="How many hosts a worker analyzes in parallel per job.",
    )
    probe_concurrency: int = Field(
        default=12,
        ge=1,
        le=64,
        description="Parallel TLS probes (protocols/ciphers) per host.",
    )
    connect_timeout: float = Field(
        default=8.0,
        gt=0,
        description="Per-connection socket timeout, in seconds.",
    )
    default_port: int = Field(
        default=443,
        description="Port used when a target does not specify one.",
    )
    check_caa: bool = Field(
        default=True,
        description="Look up DNS CAA records (via DNS-over-HTTPS) for each host.",
    )
    check_revocation: bool = Field(
        default=True,
        description=(
            "Query the OCSP responder for live revocation status. The response "
            "is fully validated (CertID match, freshness, issuer/delegated "
            "signature) and the request is SSRF-guarded; unverified responses "
            "are ignored."
        ),
    )
    caa_doh_url: str = Field(
        default="https://dns.google/resolve",
        description="DNS-over-HTTPS JSON resolver endpoint used for CAA lookups.",
    )

    # --- Caching -----------------------------------------------------------
    cache_ttl_seconds: int = Field(
        default=24 * 60 * 60,
        ge=0,
        description="How long (seconds) a host result is cached. 0 disables caching.",
    )

    # --- Public sharing ----------------------------------------------------
    enable_sharing: bool = Field(
        default=True,
        description=(
            "Allow scans to be saved and shared publicly via a unique URL. "
            "When false, the share option is rejected and hidden in the UI."
        ),
    )
    share_ttl_seconds: int = Field(
        default=24 * 60 * 60,
        ge=60,
        description="How long (seconds) a shared result stays available before it expires.",
    )

    # --- Job queue / storage ----------------------------------------------
    redis_url: str = Field(
        default="redis://localhost:6379/0",
        description="Redis connection URL used for the job queue and result cache.",
    )
    job_result_ttl_seconds: int = Field(
        default=7 * 24 * 60 * 60,
        ge=60,
        description="How long finished job records are retained in Redis.",
    )
    job_timeout_seconds: int = Field(
        default=300,
        ge=30,
        description="Maximum wall-clock time for a single scan job.",
    )
    use_inline_worker: bool = Field(
        default=False,
        description=(
            "Run jobs synchronously in-process instead of on an RQ worker. "
            "Handy for local development and tests without a worker container."
        ),
    )

    @field_validator("cors_allow_origins", mode="before")
    @classmethod
    def _split_origins(cls, value: object) -> object:
        # Allow a comma-separated string from the environment.
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value


@lru_cache
def get_settings() -> Settings:
    """Return a cached :class:`Settings` instance."""
    return Settings()


def public_config(settings: Settings) -> dict:
    """Non-sensitive configuration the UI (and MCP clients) may read.

    Shared by ``GET /api/config`` and the MCP ``get_config`` tool so the two
    front ends never drift.
    """
    return {
        "max_targets_per_request": settings.max_targets_per_request,
        "cache_ttl_seconds": settings.cache_ttl_seconds,
        "default_port": settings.default_port,
        "enable_sharing": settings.enable_sharing,
        "share_ttl_seconds": settings.share_ttl_seconds,
    }
