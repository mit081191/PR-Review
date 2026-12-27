"""Git MCP server, run in one of two modes so read and write stay separate.

read:  get_diff, get_file
write: post_comment
There is deliberately no approve or merge tool in either mode.
"""
import json
import re
import sys
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from pr_review import approval, store
from pr_review.mcp_servers import explain_errors


def build(mode: str) -> MCPServer:
    if mode not in ("read", "write"):
        raise ValueError("mode must be 'read' or 'write'")
    server = MCPServer(f"git-{mode}", version="1.0.0", log_level="WARNING")

    if mode == "read":
        read_only = ToolAnnotations(read_only_hint=True)

        @server.tool(annotations=read_only)
        @explain_errors
        def get_diff(pr_id: str) -> dict[str, Any]:
            """Return the pull request details and a unified diff for each changed file."""
            return {**store.read_json(pr_id, "meta.json"), "files": store.diff(pr_id)}

        @server.tool(annotations=read_only)
        @explain_errors
        def get_file(pr_id: str, path: str) -> dict[str, Any]:
            """Return the full text of one file at the pull request head."""
            return {"path": path, "content": store.read_file(pr_id, path)}

    else:

        @server.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False))
        @explain_errors
        def post_comment(pr_id: str, file: str, line: int, rule: str, body: str, approval_token: str) -> dict[str, Any]:
            """Post one review comment that a human has approved."""
            if not 1 <= line <= len(store.read_file(pr_id, file).splitlines()):
                raise ValueError("line is outside the file")
            if not re.fullmatch(r"(SEC|STD|ADR)-\d{3}", rule):
                raise ValueError("a valid rule id is required")
            if not approval.verify(approval_token, pr_id, file, line, rule, body):
                raise ValueError("comment has no valid human approval")
            comment = {"pr_id": pr_id, "file": file, "line": line, "rule": rule, "body": body}
            with (store.runtime_dir() / "comments.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps(comment) + "\n")
            return {"posted": True}

    return server


if __name__ == "__main__":
    build(sys.argv[1]).run("stdio")
