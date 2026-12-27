"""CI MCP server: read-only test and scan results."""
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from pr_review import store
from pr_review.mcp_servers import explain_errors

server = MCPServer("ci", version="1.0.0", log_level="WARNING")
READ_ONLY = ToolAnnotations(read_only_hint=True)


@server.tool(annotations=READ_ONLY)
@explain_errors
def get_test_results(pr_id: str) -> dict[str, Any]:
    """Return the test run summary for a pull request."""
    return store.read_json(pr_id, "ci.json")["tests"]


@server.tool(annotations=READ_ONLY)
@explain_errors
def get_scan_results(pr_id: str) -> dict[str, Any]:
    """Return static scan findings. They are hints and may be false alarms."""
    return store.read_json(pr_id, "ci.json")["scan"]


if __name__ == "__main__":
    server.run("stdio")
