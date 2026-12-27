"""Calls the security team's agent over A2A and checks what comes back."""
import os
from typing import Literal

import httpx
from a2a.client import A2ACardResolver, ClientConfig, ClientFactory
from a2a.helpers import get_data_parts, new_data_message
from a2a.types import Role, SendMessageRequest, TaskState
from pydantic import BaseModel, Field

URL = os.environ.get("SECURITY_AGENT_URL", "http://127.0.0.1:9101")


class SecurityAgentError(RuntimeError):
    pass


class SecurityFinding(BaseModel):
    file: str
    line: int = Field(ge=1)
    rule: str = Field(pattern=r"^SEC-\d{3}$")
    severity: Literal["critical", "high", "medium", "low"]
    message: str = Field(max_length=500)


class SecurityReport(BaseModel):
    task_id: str
    findings: list[SecurityFinding] = Field(max_length=200)
    unreviewed: list[str]


async def request_review(files: list[dict], url: str = URL, timeout: float = 120) -> SecurityReport:
    """files: dicts with path, content and changed_lines."""
    try:
        async with httpx.AsyncClient(timeout=timeout, trust_env=False) as http:
            card = await A2ACardResolver(http, url).get_agent_card()
            if not any(s.id == "security-review" for s in card.skills):
                raise SecurityAgentError("the agent does not offer security-review")
            if not any(i.protocol_version == "1.0" for i in card.supported_interfaces):
                raise SecurityAgentError("the agent does not support A2A 1.0")
            client = ClientFactory(ClientConfig(streaming=False, httpx_client=http)).create(card)
            message = new_data_message({"files": files}, media_type="application/json", role=Role.ROLE_USER)
            task = None
            async for event in client.send_message(SendMessageRequest(message=message)):
                if event.HasField("task"):
                    task = event.task
    except SecurityAgentError:
        raise
    except Exception as exc:
        raise SecurityAgentError(f"could not reach the security agent: {type(exc).__name__}") from exc

    if task is None or task.status.state != TaskState.TASK_STATE_COMPLETED:
        state = TaskState.Name(task.status.state) if task else "no task"
        raise SecurityAgentError(f"the security review did not complete: {state}")
    # The agent belongs to another team, so its output is checked like any other input.
    try:
        data = get_data_parts([p for a in task.artifacts for p in a.parts])[0]
        report = SecurityReport(task_id=task.id, **data)
    except (ValueError, TypeError, IndexError) as exc:
        raise SecurityAgentError("the security agent returned an invalid report") from exc
    lengths = {f["path"]: len(f["content"].splitlines()) for f in files}
    if any(f.line > lengths.get(f.file, 0) for f in report.findings):
        raise SecurityAgentError("the security agent cited a line that was not sent")
    return report
