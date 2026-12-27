"""Local model access with hard token and cost limits per run."""
import json
import os
import threading

import ollama

MODEL = os.environ.get("PR_REVIEW_MODEL", "qwen3:4b")
# The local model is free. These reference prices (USD per million tokens) show what a run would cost if hosted.
PRICE_IN = float(os.environ.get("PR_REVIEW_PRICE_IN", "0.10"))
PRICE_OUT = float(os.environ.get("PR_REVIEW_PRICE_OUT", "0.40"))


class BudgetExceeded(RuntimeError):
    pass


class LLM:
    def __init__(self, max_tokens: int = 60_000, max_cost: float = 0.02, model: str = MODEL, secrets=None, audit=None):
        self.model, self.max_tokens, self.max_cost = model, max_tokens, max_cost
        self.tokens_in = self.tokens_out = 0
        self._secrets, self._audit = secrets, audit
        self._client = ollama.Client(timeout=60)
        self._lock = threading.Lock()  # one GPU, so one request at a time; also keeps the limits exact

    @property
    def used(self) -> int:
        return self.tokens_in + self.tokens_out

    @property
    def cost(self) -> float:
        return self._price(self.tokens_in, self.tokens_out)

    @staticmethod
    def _price(tokens_in: int, tokens_out: int) -> float:
        return (tokens_in * PRICE_IN + tokens_out * PRICE_OUT) / 1_000_000

    def _log(self, event: str, **details):
        if self._audit:
            self._audit.record("model", event, model=self.model, total_tokens=self.used, cost_usd=round(self.cost, 6), **details)

    def ask(self, system: str, user: str, schema: dict, max_output: int = 200) -> dict:
        """Return JSON matching schema. Raises ValueError if the output is cut off or invalid."""
        if self._secrets:
            system, user = self._secrets.redact(system), self._secrets.redact(user)
        with self._lock:
            # About 3 characters per token is a cautious estimate for English and code.
            expected = (len(system) + len(user)) // 3
            if self.used + expected + max_output > self.max_tokens:
                self._log("blocked", reason="token limit")
                raise BudgetExceeded(f"token limit of {self.max_tokens} reached")
            if self.cost + self._price(expected, max_output) > self.max_cost:
                self._log("blocked", reason="cost limit")
                raise BudgetExceeded(f"cost limit of ${self.max_cost} reached")
            reply = self._client.chat(
                model=self.model,
                think=False if self.model.startswith("qwen3") else None,
                format=schema,
                options={"temperature": 0, "num_ctx": 4096, "num_predict": max_output},
                messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            )
            self.tokens_in += reply.prompt_eval_count or 0
            self.tokens_out += reply.eval_count or 0
            self._log("called")
        return json.loads(reply.message.content)
