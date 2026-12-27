"""A2A 1.0 server for the security review agent. Run: python -m security_agent.server"""
import asyncio
import logging
import os

import uvicorn
from a2a.helpers import get_data_parts, new_data_part, new_task_from_user_message, new_text_part
from a2a.server.agent_execution import AgentExecutor
from a2a.server.request_handlers import DefaultRequestHandlerV2
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore, TaskUpdater
from a2a.types import AgentCapabilities, AgentCard, AgentInterface, AgentProvider, AgentSkill
from pydantic import BaseModel, Field, ValidationError
from starlette.applications import Starlette

from pr_review.llm import LLM
from security_agent.reviewer import review

HOST, PORT = "127.0.0.1", int(os.environ.get("SECURITY_AGENT_PORT", "9101"))


class File(BaseModel):
    path: str = Field(min_length=1, max_length=300)
    content: str = Field(max_length=200_000)
    changed_lines: list[int] = Field(max_length=20_000)


class ReviewRequest(BaseModel):
    files: list[File] = Field(min_length=1, max_length=50)


def agent_card(port: int = PORT) -> AgentCard:
    return AgentCard(
        name="Security Review Agent",
        description="Reviews changed code for security problems and returns findings with severity. It cannot approve or merge.",
        version="1.0.0",
        provider=AgentProvider(organization="Application Security Team", url="https://example.com/appsec"),
        supported_interfaces=[AgentInterface(url=f"http://{HOST}:{port}/a2a", protocol_binding="JSONRPC", protocol_version="1.0")],
        capabilities=AgentCapabilities(streaming=False, push_notifications=False),
        default_input_modes=["application/json"],
        default_output_modes=["application/json"],
        skills=[AgentSkill(
            id="security-review", name="Security review of changed files",
            description="Input: files with path, content and changed_lines. Output: findings with file, line, rule, severity and message.",
            tags=["security", "code-review", "python"])],
    )


class SecurityExecutor(AgentExecutor):
    def __init__(self, make_llm=lambda: LLM(max_tokens=20_000)):
        self.make_llm = make_llm  # a new token budget for each task

    async def execute(self, context, event_queue):
        task = context.current_task or new_task_from_user_message(context.message)
        await event_queue.enqueue_event(task)
        updater = TaskUpdater(event_queue, task.id, task.context_id)
        try:
            data = get_data_parts(context.message.parts)
            request = ReviewRequest.model_validate(data[0] if data else {})
        except ValidationError:
            await updater.reject(updater.new_agent_message([new_text_part("Send files with path, content and changed_lines.")]))
            return
        await updater.start_work()
        try:
            result = await asyncio.to_thread(review, [f.model_dump() for f in request.files], self.make_llm())
        except Exception:
            logging.exception("security review failed")
            await updater.failed(updater.new_agent_message([new_text_part("The review failed.")]))
            return
        await updater.add_artifact([new_data_part(result, media_type="application/json")], name="security-findings")
        await updater.complete()

    async def cancel(self, context, event_queue):
        await TaskUpdater(event_queue, context.task_id, context.context_id).cancel()


def build_app(executor: AgentExecutor | None = None, port: int = PORT) -> Starlette:
    card = agent_card(port)
    handler = DefaultRequestHandlerV2(executor or SecurityExecutor(), InMemoryTaskStore(), card)
    return Starlette(routes=[*create_agent_card_routes(card), *create_jsonrpc_routes(handler, "/a2a")])


if __name__ == "__main__":
    uvicorn.run(build_app(), host=HOST, port=PORT, log_level="warning")
