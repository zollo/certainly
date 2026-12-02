"""Tests for the MCP server at /mcp.

The tools are generated from the OpenAPI schema and run the real REST routes
in-process, so these drive the endpoint over HTTP (JSON-RPC) with the network
scanner stubbed out, mirroring ``test_api.py``.
"""
import json
import os

os.environ.setdefault("CERTAINLY_USE_INLINE_WORKER", "true")
os.environ.setdefault("CERTAINLY_MAX_TARGETS_PER_REQUEST", "3")

from datetime import UTC

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from certainly import jobs  # noqa: E402
from certainly.config import get_settings  # noqa: E402
from certainly.models import HostResult  # noqa: E402

MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
TOOLS = {"version", "get_config", "scan", "get_job", "get_job_status", "get_share"}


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
def server(monkeypatch):
    # main.settings is read once at import: tests that need other values patch it.
    from certainly import main

    monkeypatch.setattr(main.settings, "max_targets_per_request", 3)
    monkeypatch.setattr(main.settings, "public_base_url", "")
    with TestClient(main.app) as client:
        yield client


def rpc(client, method, params=None, headers=None):
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    resp = client.post("/mcp", headers={**MCP_HEADERS, **(headers or {})}, content=json.dumps(body))
    assert resp.status_code == 200, resp.text
    return resp.json()["result"]


def call(client, name, arguments=None):
    """Invoke a tool and return its JSON payload."""
    result = rpc(client, "tools/call", {"name": name, "arguments": arguments or {}})
    assert not result.get("isError"), result
    return json.loads(result["content"][0]["text"])


def call_error(client, name, arguments=None):
    """Invoke a tool expected to fail; return its error text."""
    result = rpc(client, "tools/call", {"name": name, "arguments": arguments or {}})
    assert result.get("isError"), result
    return result["content"][0]["text"]


def test_tools_are_the_api_operations(server):
    from certainly.main import mcp
    from certainly.mcp_server import EXCLUDED

    listed = {t["name"] for t in rpc(server, "tools/list")["tools"]}
    assert listed == TOOLS
    # Every exclusion names a real operation (a stale entry would hide nothing).
    operation_ids = {
        op["operationId"] for item in server.app.openapi()["paths"].values() for op in item.values()
    }
    assert set(EXCLUDED) <= operation_ids
    assert {t.name for t in mcp.tools()} | set(EXCLUDED) == operation_ids


def test_public_no_key_needed(server):
    init = rpc(server, "initialize", {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "t", "version": "1"},
    })
    assert init["serverInfo"]["name"] == "certainly"
    # A bearer sent anyway is ignored.
    assert rpc(server, "tools/list", headers={"Authorization": "Bearer junk"})["tools"]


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
    # No public URL configured: root-relative links, never the internal origin.
    assert body["result_url"] == f"/api/jobs/{job_id}"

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
    from datetime import datetime

    from certainly.models import JobResult, JobStatus

    job = JobResult(
        job_id="inflight123",
        status=JobStatus.RUNNING,
        submitted_at=datetime.now(UTC),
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
    assert "Too many targets" in err


def test_scan_rejects_empty(server):
    err = call_error(server, "scan", {"targets": ["  "]})
    assert "No valid targets" in err


def test_get_unknown_job_errors(server):
    assert "Job not found" in call_error(server, "get_job", {"job_id": "does-not-exist"})


def test_scan_with_share_creates_public_share(server):
    body = call(server, "scan", {"targets": ["example.com", "test.com"], "share": True})
    assert body["share_id"]
    assert body["share_url"].endswith(f"/s/{body['share_id']}")

    shared = call(server, "get_share", {"share_id": body["share_id"]})
    assert shared["status"] == "finished"
    assert len(shared["results"]) == 2
    assert shared["share_expires_at"] is not None


def test_unknown_share_errors(server):
    assert "not found" in call_error(server, "get_share", {"share_id": "nonexistent-token"}).lower()


def test_queue_unavailable_is_a_503(server, monkeypatch):
    # A transient infra failure stays distinguishable from a bad request (503 vs 4xx).
    from certainly import main
    from certainly.jobs import QueueUnavailableError

    def boom(*args, **kwargs):
        raise QueueUnavailableError("Job queue is unavailable (cannot reach Redis).")

    monkeypatch.setattr(main, "submit_scan_request", boom)
    assert call_error(server, "scan", {"targets": ["example.com"]}).startswith("503")


def test_scan_share_rejected_when_sharing_disabled(server, monkeypatch):
    from certainly import main

    monkeypatch.setattr(main.settings, "enable_sharing", False)
    err = call_error(server, "scan", {"targets": ["example.com"], "share": True})
    assert "sharing is disabled" in err.lower()


def test_public_base_url_builds_absolute_links(server, monkeypatch):
    from certainly import main

    monkeypatch.setattr(main.settings, "public_base_url", "https://certainly.example")
    body = call(server, "scan", {"targets": ["example.com"]})
    assert body["result_url"].startswith("https://certainly.example/api/jobs/")
    assert body["status_url"].startswith("https://certainly.example/api/jobs/")
    # REST callers keep their own origin.
    rest = server.post("/api/scan", json={"targets": ["example.com"]}).json()
    assert rest["result_url"].startswith("http://testserver/api/jobs/")


def test_metrics_stay_in_cluster(server):
    assert server.get("/metrics").status_code == 200
    proxied = server.get("/metrics", headers={"X-Forwarded-For": "203.0.113.9"})
    assert proxied.status_code == 404


def test_published_docs_are_current(tmp_path, monkeypatch):
    """docs/openapi.json and docs/mcp-tools.json match the code, written through the
    same `python -m certainly.openapi_export` command line the docs give."""
    import sys
    from pathlib import Path

    from certainly import __version__, openapi_export

    docs = Path(__file__).resolve().parent.parent / "docs"
    # The package version, whatever CERTAINLY_VERSION the environment carries.
    monkeypatch.setattr(sys, "argv", [
        "certainly.openapi_export", str(tmp_path / "openapi.json"),
        "--mcp-tools", str(tmp_path / "mcp-tools.json"), "--version", __version__,
    ])
    openapi_export.main()
    for name in ("openapi.json", "mcp-tools.json"):
        assert (docs / name).read_text() == (tmp_path / name).read_text(), (
            f"docs/{name} is stale: run `python -m certainly.openapi_export docs/openapi.json "
            f"--mcp-tools docs/mcp-tools.json --version {__version__}`"
        )
