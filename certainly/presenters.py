"""Response/presentation shaping shared by the API and the MCP server.

These helpers turn internal objects (``JobResult``, ``Settings``) into the
outward-facing shapes both front ends return, so the HTTP API (``main.py``) and
the MCP server (``mcp_server.py``) stay in lockstep. They live here, above the
job/queue and settings layers, so those lower layers don't depend on web-facing
shapes or API route paths.
"""
from __future__ import annotations

from .config import Settings
from .models import JobResult, JobStatus, SubmitResponse


def build_submit_response(job: JobResult, base_url: str = "") -> SubmitResponse:
    """Build the public submit response for ``job``.

    ``base_url`` is the absolute origin (e.g. ``https://certainly.zollo.net``)
    the status/result/share links should be rooted at. When empty, root-relative
    paths are produced, which suits callers without a request context.
    """
    base = base_url.rstrip("/")
    share_url = f"{base}/s/{job.share_id}" if job.share_id else None
    return SubmitResponse(
        job_id=job.job_id,
        status=job.status,
        targets=job.targets,
        status_url=f"{base}/api/jobs/{job.job_id}/status",
        result_url=f"{base}/api/jobs/{job.job_id}",
        share_id=job.share_id,
        share_url=share_url,
    )


def job_status_view(job: JobResult) -> dict:
    """Return the lightweight polling view of a job (shared by API and MCP)."""
    total = len(job.targets)
    completed = len(job.results) if job.status == JobStatus.FINISHED else 0
    return {
        "job_id": job.job_id,
        "status": job.status,
        "total": total,
        "completed": completed,
        "submitted_at": job.submitted_at,
        "finished_at": job.finished_at,
    }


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
