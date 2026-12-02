"""MCP server, served over streamable HTTP at /mcp by the API process.

The tools are generated from the REST API's own OpenAPI schema when the app starts
(`zollo_platform.mcp`): every operation becomes a tool named after its
`operationId`, and calling a tool runs the real REST route in-process, so
validation, queueing and errors are exactly the API's. Adding or changing a route
changes the MCP server with no extra code. Operations that make no sense for an AI
client are listed in `EXCLUDED` with the reason; `tests/test_mcp.py` fails if an
entry goes stale, and CI fails if `docs/mcp-tools.json` (the published tool list)
differs from what the code serves.

The API has no accounts, so the server is public: no key is needed, like the REST
API itself. The transport is stateless (JSON responses), so any number of API
replicas can serve it.
"""
from __future__ import annotations

from fastapi import FastAPI
from zollo_platform.mcp import MCP_PATH, OpenAPIMCP, tools_document

from .version import get_build_info

__all__ = [
    "EXCLUDED",
    "INSTRUCTIONS",
    "MCP_INTERNAL_HOST",
    "MCP_PATH",
    "SERVER_NAME",
    "create_mcp",
    "tools_document",
]

SERVER_NAME = "certainly"
# The origin of the in-process requests a tool call makes (zollo_platform.mcp).
MCP_INTERNAL_HOST = f"{SERVER_NAME}.internal"

INSTRUCTIONS = """\
Certainly analyzes the SSL/TLS posture of one or more servers: their certificates,
protocol versions and cipher suites, scored 0-100 with a letter grade (A+ ... F).
Call scan with the hostnames to analyze; it returns a job id. Poll get_job_status
until status is "finished", then read the full results with get_job. get_config
gives the per-request target limit. These tools are the REST API's operations.
"""

# Operations that are not exposed as tools, and why. Everything else is.
EXCLUDED: dict[str, str] = {
    "health": "Infrastructure probe.",
}


def create_mcp(app: FastAPI) -> OpenAPIMCP:
    """Certainly's MCP server for `app` (call `.mount()` once the API routes are added)."""
    return OpenAPIMCP(
        app,
        name=SERVER_NAME,
        title="Certainly",
        version=get_build_info()["version"],
        instructions=INSTRUCTIONS,
        excluded=EXCLUDED,
        # Public: the REST API has no accounts either.
        resolve_user=None,
    )
