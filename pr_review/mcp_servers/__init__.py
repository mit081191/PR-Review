import functools

from mcp.server.mcpserver.exceptions import ToolError


def explain_errors(tool):
    """Return ValueError messages to the caller instead of a generic crash message."""
    @functools.wraps(tool)
    def wrapper(*args, **kwargs):
        try:
            return tool(*args, **kwargs)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc
    return wrapper
