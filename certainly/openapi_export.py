"""Write the OpenAPI spec (and the MCP tool list) to files.

    python -m certainly.openapi_export docs/openapi.json \
        [--mcp-tools docs/mcp-tools.json] [--version X.Y.Z]

CI checks that both files in docs/ are current, and attaches versioned copies to
every GitHub release. The MCP tools are generated from the OpenAPI schema, so they
change whenever the API does.
"""
from __future__ import annotations

from zollo_platform.openapi_export import cli


def main() -> None:
    cli(app_target="certainly.main:app", mcp_target="certainly.main:mcp")


if __name__ == "__main__":
    main()
