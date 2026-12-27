"""Starts the security agent for a demo when it is not already running."""
import os
import subprocess
import sys
import time
from contextlib import contextmanager

import httpx

from pr_review.store import ROOT


def _answers(url: str) -> bool:
    try:
        return httpx.get(f"{url}/.well-known/agent-card.json", trust_env=False, timeout=3).status_code == 200
    except httpx.TransportError:
        return False


@contextmanager
def security_agent(port: int = 9101):
    """Yield the agent's URL. Stops the agent afterwards only if it was started here."""
    url = f"http://127.0.0.1:{port}"
    process = None
    if not _answers(url):
        process = subprocess.Popen([sys.executable, "-m", "security_agent.server"], cwd=ROOT,
                                   env={**os.environ, "SECURITY_AGENT_PORT": str(port)})
        deadline = time.time() + 30
        while not _answers(url):
            if process.poll() is not None or time.time() > deadline:
                process.kill()
                raise RuntimeError("the security agent did not start")
            time.sleep(0.3)
    try:
        yield url
    finally:
        if process:
            process.terminate()
            process.wait(10)
