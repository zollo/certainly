"""FastAPI application exposing the Certainly API and web UI."""
from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from functools import lru_cache
from html import escape
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from zollo_platform.observability import install_observability

from .config import get_settings
from .jobs import (
    InvalidScanRequest,
    QueueUnavailableError,
    SharingDisabledError,
    get_job,
    get_share,
    submit_scan_request,
)
from .mcp_server import MCP_INTERNAL_HOST, create_mcp
from .models import ScanRequest, SubmitResponse
from .presenters import build_submit_response, job_status_view, public_config
from .version import format_build_line, get_build_info

STATIC_DIR = Path(__file__).parent / "web" / "static"


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    async with mcp.lifespan():
        yield


app = FastAPI(
    title="Certainly",
    description="An open-source SSL/TLS analyzer — inspect certificates, "
                "protocols, and cipher suites, and score security posture.",
    version=get_build_info()["version"],
    lifespan=lifespan,
)

settings = get_settings()
mcp = create_mcp(app)
install_observability(app, service="certainly")


@app.middleware("http")
async def metrics_stay_in_cluster(request: Request, call_next):
    """The ingress sends every path to this app, and the API is public; Prometheus
    scrapes the pod directly, without forwarding headers."""
    if request.url.path == "/metrics" and any(
        h in request.headers
        for h in ("x-forwarded-for", "x-forwarded-host", "x-real-ip", "forwarded")
    ):
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    return await call_next(request)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allow_origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health", tags=["meta"], operation_id="health")
def health() -> dict:
    """Liveness probe."""
    return {"status": "ok", "service": "certainly"}


@app.get("/api/version", tags=["meta"], operation_id="version")
def version() -> dict:
    """Build metadata: version, commit and build date."""
    return get_build_info()


@app.get("/api/config", tags=["meta"], operation_id="get_config")
def config() -> dict:
    """Non-sensitive configuration: the per-request target limit, cache TTL, default port and sharing."""  # noqa: E501
    return public_config(settings)


@app.post("/api/scan", response_model=SubmitResponse, tags=["scan"], operation_id="scan")
def create_scan(request: ScanRequest, http_request: Request) -> SubmitResponse:
    """Queue an SSL/TLS scan for one or more targets and return a job id.

    Targets are hostnames or URLs (`example.com`, `example.com:8443`,
    `https://example.com`), at most `max_targets_per_request` (see the config). The
    scan runs asynchronously: poll the status URL until it reports `finished`, then
    read the full job. `share` also saves the result under a public, expiring share
    URL (when sharing is enabled). A 503 means the job queue is briefly unreachable:
    the same request may succeed on retry.
    """
    try:
        job = submit_scan_request(
            request.targets,
            bypass_cache=request.bypass_cache,
            share=request.share,
            simulate_clients=request.simulate_clients,
            settings=settings,
        )
    except InvalidScanRequest as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except SharingDisabledError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except QueueUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    # Links are rooted at the caller's origin. An MCP tool call runs this route
    # in-process, with an internal origin no client can reach, so its links use the
    # configured public URL instead (root-relative when that is unset).
    if http_request.url.hostname == MCP_INTERNAL_HOST:
        base = settings.public_base_url
    else:
        base = str(http_request.base_url)
    return build_submit_response(job, base)


@app.get("/api/jobs/{job_id}", tags=["scan"], operation_id="get_job")
def read_job(job_id: str):
    """Return the full job record, including results when finished."""
    job = get_job(job_id, settings=settings)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found.")
    return job


@app.get("/api/shares/{share_id}", tags=["share"], operation_id="get_share")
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


@app.get("/api/jobs/{job_id}/status", tags=["scan"], operation_id="get_job_status")
def read_job_status(job_id: str) -> dict:
    """Return a lightweight status view for polling (`finished` when results are ready)."""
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


# The MCP endpoint, after every API route (its tools come from the OpenAPI schema).
mcp.mount()
