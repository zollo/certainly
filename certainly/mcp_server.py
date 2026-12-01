"""Model Context Protocol (MCP) server for Certainly.

This exposes the same operations as the HTTP API (``certainly/main.py``) as MCP
tools, so an MCP client (an LLM agent, an IDE, ...) can drive SSL/TLS scans the
same way the REST API or web UI does. Each tool is a thin wrapper over the same
underlying functions the API routes call (``certainly.jobs`` and friends), so
there is a single source of truth for validation, queueing and response shapes.

Tools (mirroring the API endpoints):

* ``health``           -> ``GET /api/health``
* ``version``          -> ``GET /api/version``
* ``get_config``       -> ``GET /api/config``
* ``scan``             -> ``POST /api/scan`` (returns a job id; poll for results)
* ``get_job``          -> ``GET /api/jobs/{id}``
* ``get_job_status``   -> ``GET /api/jobs/{id}/status``
* ``get_share``        -> ``GET /api/shares/{id}``

Run it with ``python -m certainly.mcp_server`` (stdio by default) or over an
HTTP transport by setting ``CERTAINLY_MCP_TRANSPORT=streamable-http`` (see
``certainly.config.Settings`` for host/port/path). The same container image
runs the API, a worker, or this server depending on the command.
"""
from __future__ import annotations

import sys
from typing import Optional

from mcp.server.fastmcp import FastMCP
from pydantic_core import to_jsonable_python

from .config import Settings, get_settings
from .jobs import (
    InvalidScanRequest,
    QueueUnavailableError,
    SharingDisabledError,
    get_job as _get_job,
    get_share as _get_share,
    submit_scan_request,
)
from .presenters import build_submit_response, job_status_view, public_config
from .version import get_build_info

INSTRUCTIONS = (
    "Certainly analyzes the SSL/TLS posture of one or more servers: their "
    "certificates, protocol versions and cipher suites, scored 0-100 with a "
    "letter grade (A+ ... F). Call 'scan' with the hostnames to analyze; it "
    "returns a job id. Poll 'get_job_status' until status is 'finished', then "
    "read the full results with 'get_job'. These tools mirror the HTTP API."
)


def build_server(settings: Optional[Settings] = None) -> FastMCP:
    """Construct the Certainly MCP server with all tools registered."""
    settings = settings or get_settings()

    mcp = FastMCP(
        name="certainly",
        instructions=INSTRUCTIONS,
        host=settings.mcp_host,
        port=settings.mcp_port,
        streamable_http_path=settings.mcp_path,
        stateless_http=settings.mcp_stateless_http,
    )

    @mcp.tool()
    def health() -> dict:
        """Liveness probe. Mirrors GET /api/health."""
        return {"status": "ok", "service": "certainly"}

    @mcp.tool()
    def version() -> dict:
        """Build metadata (version, commit, build date). Mirrors GET /api/version."""
        return get_build_info()

    @mcp.tool()
    def get_config() -> dict:
        """Non-sensitive server configuration (limits, sharing). Mirrors GET /api/config."""
        return public_config(settings)

    @mcp.tool()
    def scan(
        targets: list[str],
        bypass_cache: bool = False,
        share: bool = False,
    ) -> dict:
        """Queue an SSL/TLS scan for one or more targets. Mirrors POST /api/scan.

        Args:
            targets: Hostnames or URLs to analyze, e.g. "example.com",
                "example.com:8443" or "https://example.com". At least one, and
                at most the server's configured maximum (see get_config).
            bypass_cache: Force a fresh scan even if a cached result exists.
            share: Save the result and mint a public, expiring share URL
                (only when the server has sharing enabled).

        Returns the job record (job_id, status, status_url, result_url, and the
        share id/url when requested). The scan runs asynchronously: poll
        get_job_status until it reports "finished", then call get_job.

        Errors: a bad request (no valid targets, too many, or sharing disabled)
        is a permanent failure. If the job queue is temporarily unreachable the
        error message is prefixed "Temporarily unavailable, retry later:" — the
        signal that the same call may succeed on retry (the HTTP API returns 503
        rather than 4xx for this case).
        """
        try:
            job = submit_scan_request(
                targets,
                bypass_cache=bypass_cache,
                share=share,
                settings=settings,
            )
        except (InvalidScanRequest, SharingDisabledError) as exc:
            # Permanent, caller-fault errors (bad input / sharing off).
            raise ValueError(str(exc)) from exc
        except QueueUnavailableError as exc:
            # Transient infrastructure failure — flag it as retryable so an
            # agent can tell it apart from a permanent bad-request error (the
            # HTTP API draws the same line via 503 vs 4xx).
            raise RuntimeError(f"Temporarily unavailable, retry later: {exc}") from exc

        return build_submit_response(job, settings.public_base_url).model_dump(
            mode="json"
        )

    @mcp.tool()
    def get_job(job_id: str) -> dict:
        """Return the full job record, including results when finished. Mirrors GET /api/jobs/{id}."""
        job = _get_job(job_id, settings=settings)
        if job is None:
            raise ValueError("Job not found.")
        return job.model_dump(mode="json")

    @mcp.tool()
    def get_job_status(job_id: str) -> dict:
        """Return a lightweight status view for polling. Mirrors GET /api/jobs/{id}/status."""
        job = _get_job(job_id, settings=settings)
        if job is None:
            raise ValueError("Job not found.")
        # job_status_view holds datetimes and a status enum; serialize the whole
        # view generically so any field added to it stays correctly encoded.
        return to_jsonable_python(job_status_view(job))

    @mcp.tool()
    def get_share(share_id: str) -> dict:
        """Return a publicly shared result by token. Mirrors GET /api/shares/{id}."""
        if not settings.enable_sharing:
            raise ValueError("Sharing is disabled.")
        job = _get_share(share_id, settings=settings)
        if job is None:
            raise ValueError("Shared result not found or expired.")
        return job.model_dump(mode="json")

    return mcp


def main() -> int:
    """Entry point for ``python -m certainly.mcp_server`` / ``certainly-mcp``.

    The transport is chosen entirely by configuration (``CERTAINLY_MCP_TRANSPORT``,
    validated at load), matching the no-flags worker entry point.
    """
    settings = get_settings()
    transport = settings.mcp_transport

    mcp = build_server(settings)
    if transport == "stdio":
        print("[certainly] MCP server on stdio", file=sys.stderr)
    else:
        print(
            f"[certainly] MCP server ({transport}) on "
            f"{settings.mcp_host}:{settings.mcp_port}{settings.mcp_path}",
            file=sys.stderr,
        )
    mcp.run(transport=transport)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
