"""Tests for the MCP server.

The MCP tools are thin wrappers over the same functions the HTTP API uses, so
these exercise the tools end-to-end (via ``FastMCP.call_tool``) with the real
network scanner stubbed out — mirroring ``test_api.py`` so both front ends are
covered the same way.
"""
import asyncio
import json
import os

os.environ.setdefault("CERTAINLY_USE_INLINE_WORKER", "true")
os.environ.setdefault("CERTAINLY_MAX_TARGETS_PER_REQUEST", "3")

import pytest  # noqa: E402

from certainly import jobs  # noqa: E402
from certainly.config import get_settings  # noqa: E402
from certainly.models import HostResult  # noqa: E402


@pytest.fixture(autouse=True)
def _stub_scanner(monkeypatch):
    """Replace the real network scanner with a deterministic stub."""
    def fake_analyze_targets(raws, **kwargs):
        return [
            HostResult(
                target=raw, hostname=raw, port=443, reachable=True,
                score=95, grade="A+",
            )
            for raw in raws
        ]

    monkeypatch.setattr(jobs, "analyze_targets", fake_analyze_targets)
    yield


@pytest.fixture
def server():
    get_settings.cache_clear()
    from certainly.mcp_server import build_server
    return build_server()


def call(server, name, arguments=None):
    """Invoke an MCP tool and return its decoded JSON payload.

    FastMCP's call_tool returns a sequence of content blocks; some SDK versions
    wrap it as a ``(content, structured)`` tuple. The tool bodies here return a
    dict, which serializes to a single JSON ``TextContent`` block, so we assert
    that shape before indexing rather than failing obscurely if it changes.
    """
    content = asyncio.run(server.call_tool(name, arguments or {}))
    if isinstance(content, tuple):  # some versions return (content, structured)
        content = content[0]
    assert content and hasattr(content[0], "text"), f"unexpected result: {content!r}"
    return json.loads(content[0].text)


def call_error(server, name, arguments=None):
    """Invoke a tool expected to fail; return the raised exception."""
    with pytest.raises(Exception) as excinfo:  # noqa: PT011 - FastMCP wraps errors
        asyncio.run(server.call_tool(name, arguments or {}))
    return excinfo.value


def test_tools_mirror_the_api(server):
    names = {t.name for t in asyncio.run(server.list_tools())}
    assert names == {
        "health",
        "version",
        "get_config",
        "scan",
        "get_job",
        "get_job_status",
        "get_share",
    }


def test_health(server):
    assert call(server, "health") == {"status": "ok", "service": "certainly"}


def test_version(server):
    body = call(server, "version")
    assert body["version"]
    assert body["commit"]
    assert body["build_date"]


def test_get_config_exposes_limit(server):
    cfg = call(server, "get_config")
    assert cfg["max_targets_per_request"] == 3
    assert cfg["enable_sharing"] is True
    assert cfg["share_ttl_seconds"] > 0


def test_scan_end_to_end(server):
    body = call(server, "scan", {"targets": ["example.com", "test.com"]})
    job_id = body["job_id"]
    assert body["status"] in {"queued", "finished"}
    assert body["result_url"].endswith(f"/api/jobs/{job_id}")

    job = call(server, "get_job", {"job_id": job_id})
    assert job["status"] == "finished"
    assert len(job["results"]) == 2
    assert job["results"][0]["grade"] == "A+"


def test_scan_status_view(server):
    body = call(server, "scan", {"targets": ["example.com"]})
    status = call(server, "get_job_status", {"job_id": body["job_id"]})
    assert status["status"] == "finished"
    assert status["total"] == 1
    assert status["completed"] == 1


def test_status_view_of_in_flight_job(server):
    # The inline worker finishes synchronously, so store a still-queued job
    # directly to exercise the completed=0 / finished_at=None path.
    from datetime import datetime, timezone

    from certainly.models import JobResult, JobStatus

    get_settings.cache_clear()
    job = JobResult(
        job_id="inflight123",
        status=JobStatus.RUNNING,
        submitted_at=datetime.now(timezone.utc),
        targets=["example.com", "test.com"],
    )
    jobs._store_for(get_settings()).save(job)

    status = call(server, "get_job_status", {"job_id": "inflight123"})
    assert status["status"] == "running"
    assert status["total"] == 2
    assert status["completed"] == 0
    assert status["finished_at"] is None


def test_scan_rejects_too_many_targets(server):
    err = call_error(server, "scan", {"targets": ["a.com", "b.com", "c.com", "d.com"]})
    assert "Too many targets" in str(err)


def test_scan_rejects_empty(server):
    err = call_error(server, "scan", {"targets": ["  "]})
    assert "No valid targets" in str(err)


def test_get_unknown_job_errors(server):
    err = call_error(server, "get_job", {"job_id": "does-not-exist"})
    assert "Job not found" in str(err)


def test_scan_with_share_creates_public_share(server):
    body = call(server, "scan", {"targets": ["example.com", "test.com"], "share": True})
    assert body["share_id"]
    assert body["share_url"].endswith(f"/s/{body['share_id']}")

    shared = call(server, "get_share", {"share_id": body["share_id"]})
    assert shared["status"] == "finished"
    assert len(shared["results"]) == 2
    assert shared["share_expires_at"] is not None


def test_unknown_share_errors(server):
    err = call_error(server, "get_share", {"share_id": "nonexistent-token"})
    assert "not found" in str(err).lower()


def test_queue_unavailable_is_flagged_retryable(server, monkeypatch):
    # A transient infra failure must stay distinguishable from a bad request,
    # mirroring the API's 503-vs-4xx split.
    from certainly import mcp_server
    from certainly.jobs import QueueUnavailableError

    def boom(*args, **kwargs):
        raise QueueUnavailableError("Job queue is unavailable (cannot reach Redis).")

    monkeypatch.setattr(mcp_server, "submit_scan_request", boom)
    err = call_error(server, "scan", {"targets": ["example.com"]})
    assert "retry" in str(err).lower()


def test_scan_share_rejected_when_sharing_disabled(monkeypatch):
    monkeypatch.setenv("CERTAINLY_ENABLE_SHARING", "false")
    get_settings.cache_clear()
    from certainly.mcp_server import build_server
    srv = build_server()
    try:
        err = call_error(srv, "scan", {"targets": ["example.com"], "share": True})
        assert "sharing is disabled" in str(err).lower()
    finally:
        get_settings.cache_clear()


def test_public_base_url_builds_absolute_links(monkeypatch):
    monkeypatch.setenv("CERTAINLY_PUBLIC_BASE_URL", "https://certainly.example")
    get_settings.cache_clear()
    from certainly.mcp_server import build_server
    srv = build_server()
    try:
        body = call(srv, "scan", {"targets": ["example.com"]})
        assert body["result_url"].startswith("https://certainly.example/api/jobs/")
        assert body["status_url"].startswith("https://certainly.example/api/jobs/")
    finally:
        get_settings.cache_clear()
