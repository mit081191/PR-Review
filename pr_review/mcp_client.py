"""Connects to the MCP servers over stdio."""
import os
import sys
from contextlib import asynccontextmanager

from mcp import Client, StdioServerParameters

from pr_review.store import ROOT

SERVERS = {
    "git-read": ["-m", "pr_review.mcp_servers.git_server", "read"],
    "git-write": ["-m", "pr_review.mcp_servers.git_server", "write"],
    "ci": ["-m", "pr_review.mcp_servers.ci_server"],
}


class ToolError(RuntimeError):
    pass


@asynccontextmanager
async def connect(name: str):
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    if name != "git-write":
        env.pop("PR_APPROVAL_KEY", None)  # only the write server needs it
    params = StdioServerParameters(command=sys.executable, args=SERVERS[name], env=env, cwd=str(ROOT))
    try:
        async with Client(params, read_timeout_seconds=30) as client:
            yield client
    except BaseExceptionGroup as group:
        # The transport's task group wraps errors; surface a lone cause directly.
        error = group
        while isinstance(error, BaseExceptionGroup) and len(error.exceptions) == 1:
            error = error.exceptions[0]
        raise error


async def call(client: Client, tool: str, **arguments) -> dict:
    result = await client.call_tool(tool, arguments)
    if result.is_error:
        raise ToolError(" ".join(getattr(c, "text", "") for c in result.content))
    return result.structured_content
