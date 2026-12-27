"""Local model access with a hard token limit per run."""
import json
import os

import ollama

MODEL = os.environ.get("PR_REVIEW_MODEL", "qwen3:4b")


class BudgetExceeded(RuntimeError):
    pass


class LLM:
    def __init__(self, max_tokens: int = 60_000, model: str = MODEL):
        self.model, self.max_tokens, self.used = model, max_tokens, 0
        self._client = ollama.Client(timeout=60)

    def ask(self, system: str, user: str, schema: dict, max_output: int = 200) -> dict:
        """Return JSON matching schema. Raises ValueError if the output is cut off or invalid."""
        # About 3 characters per token is a cautious estimate for English and code.
        if self.used + (len(system) + len(user)) // 3 + max_output > self.max_tokens:
            raise BudgetExceeded(f"token limit of {self.max_tokens} reached")
        reply = self._client.chat(
            model=self.model,
            think=False if self.model.startswith("qwen3") else None,
            format=schema,
            options={"temperature": 0, "num_ctx": 4096, "num_predict": max_output},
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
        )
        self.used += (reply.prompt_eval_count or 0) + (reply.eval_count or 0)
        return json.loads(reply.message.content)
