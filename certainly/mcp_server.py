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

import argparse
import sys
from typing import Optional

from mcp.server.fastmcp import FastMCP

from .config import Settings, get_settings, public_config
from .jobs import (
    InvalidScanRequest,
    QueueUnavailableError,
    SharingDisabledError,
    build_submit_response,
    job_status_view,
    submit_scan_request,
)
from .jobs import get_job as _get_job
from .jobs import get_share as _get_share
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
        view = job_status_view(job)
        # job_status_view returns a datetime for the timestamps; serialize them.
        for key in ("submitted_at", "finished_at"):
            value = view.get(key)
            if value is not None and hasattr(value, "isoformat"):
                view[key] = value.isoformat()
        return view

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


def main(argv: Optional[list[str]] = None) -> int:
    """Entry point for ``python -m certainly.mcp_server`` / ``certainly-mcp``."""
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Certainly MCP server.")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default=settings.mcp_transport,
        help="Transport to serve (default from CERTAINLY_MCP_TRANSPORT).",
    )
    args = parser.parse_args(argv)

    mcp = build_server(settings)
    if args.transport == "stdio":
        print("[certainly] MCP server on stdio", file=sys.stderr)
    else:
        print(
            f"[certainly] MCP server ({args.transport}) on "
            f"{settings.mcp_host}:{settings.mcp_port}{settings.mcp_path}",
            file=sys.stderr,
        )
    mcp.run(transport=args.transport)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
