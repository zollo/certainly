"""FastAPI application exposing the Certainly API and web UI."""
from __future__ import annotations

from pathlib import Path

from functools import lru_cache
from html import escape

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from .config import get_settings
from .jobs import (
    InvalidScanRequest,
    QueueUnavailableError,
    SharingDisabledError,
    get_job,
    get_share,
    submit_scan_request,
)
from .models import ScanRequest, SubmitResponse
from .presenters import build_submit_response, job_status_view, public_config
from .version import format_build_line, get_build_info

STATIC_DIR = Path(__file__).parent / "web" / "static"

app = FastAPI(
    title="Certainly",
    description="An open-source SSL/TLS analyzer — inspect certificates, "
                "protocols, and cipher suites, and score security posture.",
    version="1.0.0",
)

settings = get_settings()

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allow_origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health", tags=["meta"])
def health() -> dict:
    """Simple liveness probe."""
    return {"status": "ok", "service": "certainly"}


@app.get("/api/version", tags=["meta"])
def version() -> dict:
    """Expose build metadata (version, commit, build date) for the UI footer."""
    return get_build_info()


@app.get("/api/config", tags=["meta"])
def config() -> dict:
    """Expose non-sensitive configuration the UI needs (e.g. limits)."""
    return public_config(settings)


@app.post("/api/scan", response_model=SubmitResponse, tags=["scan"])
def create_scan(request: ScanRequest, http_request: Request) -> SubmitResponse:
    """Queue a scan for one or more targets and return a job id."""
    try:
        job = submit_scan_request(
            request.targets,
            bypass_cache=request.bypass_cache,
            share=request.share,
            settings=settings,
        )
    except InvalidScanRequest as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except SharingDisabledError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except QueueUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))

    base = str(http_request.base_url).rstrip("/")
    return build_submit_response(job, base)


@app.get("/api/jobs/{job_id}", tags=["scan"])
def read_job(job_id: str):
    """Return the full job record, including results when finished."""
    job = get_job(job_id, settings=settings)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found.")
    return job


@app.get("/api/shares/{share_id}", tags=["share"])
def read_share(share_id: str):
    """Return a publicly shared result (no auth). 404 once it expires."""
    if not settings.enable_sharing:
        raise HTTPException(status_code=404, detail="Sharing is disabled.")
    job = get_share(share_id, settings=settings)
    if job is None:
        raise HTTPException(
            status_code=404, detail="Shared result not found or expired."
        )
    return job


@app.get("/api/jobs/{job_id}/status", tags=["scan"])
def read_job_status(job_id: str) -> dict:
    """Return a lightweight status view for polling."""
    job = get_job(job_id, settings=settings)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found.")
    return job_status_view(job)


# --------------------------------------------------------------------------- #
# Static web UI
# --------------------------------------------------------------------------- #
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @lru_cache
    def _index_html() -> str:
        """Index page with the build-info line rendered into the footer.

        Rendering server-side (rather than fetching it from the client) means
        the build identity is always present in the delivered HTML, so it stays
        visible even if client JS or the /api/version fetch never runs. Cached:
        both the template and the build info are fixed for the process lifetime.
        """
        html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
        return html.replace("<!--BUILD_INFO-->", escape(format_build_line()))

    @app.get("/", include_in_schema=False)
    def index() -> HTMLResponse:
        return HTMLResponse(_index_html())

    @app.get("/s/{share_id}", include_in_schema=False)
    def share_page(share_id: str) -> HTMLResponse:
        # Same single-page app; the client detects the /s/ path and renders
        # the shared result read-only by fetching /api/shares/{id}.
        return HTMLResponse(_index_html())
