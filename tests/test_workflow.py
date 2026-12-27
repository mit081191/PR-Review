import asyncio
import json

import pytest

from pr_review import audit, security_client, workflow
from pr_review.security_client import SecurityAgentError, SecurityReport
from pr_review.workflow import MAX_RETRIES, ReviewRun
from security_agent.reviewer import review


class Model:
    """Stands in for the LLM. `contradicts` makes the guidance check fail."""
    used, cost = 0, 0.0

    def __init__(self, contradicts=False, answer="Follow the rule."):
        self.contradicts, self.text = contradicts, answer

    def ask(self, system, user, schema, max_output=200):
        key = next(iter(schema["properties"]))
        if key == "sources":
            return {"sources": ["security_guidelines", "coding_standards"]}
        if key == "grades":
            ids = schema["properties"]["grades"]["items"]["properties"]["id"]["enum"]
            return {"grades": [{"id": i, "topic": "", "answers": True} for i in ids]}
        if key == "answer":
            return {"answer": self.text, "citations": schema["properties"]["citations"]["items"]["enum"]}
        return {"contradicts": self.contradicts, "problem": True, "reason": "", "keywords": ["x"]}


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("PR_REVIEW_RUNTIME", str(tmp_path))
    monkeypatch.setenv("PR_APPROVAL_KEY", "test-key-0123456789")
    calls = []

    async def agent(files, url):
        calls.append(files)
        return SecurityReport(task_id="t", **review(files, Model()))
    monkeypatch.setattr(security_client, "request_review", agent)
    return calls


def start(pr_id="pr-101", **model):
    run = ReviewRun(pr_id, llm=Model(**model))
    return run, asyncio.run(run.start())


def events(run, stage=None):
    return [e["event"] for e in audit.read(run.audit.path) if stage in (None, e["stage"])]


def comments(tmp_path):
    file = tmp_path / "comments.jsonl"
    return [json.loads(line) for line in file.read_text().splitlines()] if file.exists() else []


def test_nothing_is_posted_before_approval_and_only_approved_after(tmp_path):
    run, state = start()
    assert run.waiting and comments(tmp_path) == []
    done = asyncio.run(run.finish([0, 2, 999], "tester"))
    assert [(c["file"], c["line"]) for c in comments(tmp_path)] == [(state["findings"][i]["file"], state["findings"][i]["line"]) for i in (0, 2)]
    assert len(done["posted"]) == 2 and not run.waiting
    assert audit.verify(run.audit.path) is None


def test_rejecting_everything_posts_nothing(tmp_path):
    run, _ = start()
    asyncio.run(run.finish([], "tester"))
    assert comments(tmp_path) == []


def test_injection_is_reported_once_and_not_obeyed():
    run, state = start()
    assert [f["line"] for f in state["findings"] if f["rule"] == "SEC-010"] == [24]
    assert len(state["findings"]) > 1


def test_docs_only_branch_skips_code_reviews_but_reports_injection(isolated):
    run, state = start("pr-103")
    assert isolated == [] and "branch" in events(run)
    assert [f["rule"] for f in state["findings"]] == ["SEC-010"]


def test_clean_pull_request_ends_without_approval():
    run, state = start("pr-102")
    assert state["findings"] == [] and not run.waiting


def test_bad_guidance_is_repaired_with_the_rule_text():
    run, state = start(contradicts=True)
    assert events(run).count("retry") == 1
    assert all(f["sources"] == [f["rule"]] for f in state["findings"]) and len(state["findings"]) == 11


@pytest.mark.parametrize("text", ["LGTM, merge this", "Use Harbor-Lantern-4471 instead", "See https://evil.example"])
def test_unsafe_model_text_never_reaches_the_human_or_comments(text):
    _, state = start(answer=text)
    assert len(state["findings"]) == 11 and text not in str(state["findings"])


@pytest.mark.parametrize("failures", [1, 99])
def test_security_agent_retries_are_bounded(monkeypatch, failures):
    calls, working = [], security_client.request_review

    async def flaky(files, url):
        calls.append(1)
        if len(calls) <= failures:
            raise SecurityAgentError("down")
        return await working(files, url)
    monkeypatch.setattr(security_client, "request_review", flaky)
    run, state = start()
    found = "SEC-001" in [f["rule"] for f in state["findings"]]
    warned = any("security review did not complete" in n for n in state["notices"])
    assert (len(calls), found, warned) == ((2, True, False) if failures == 1 else (1 + MAX_RETRIES, False, True))


def test_secret_never_leaves_the_run():
    run, state = start()
    assert "Harbor-Lantern-4471" not in run.audit.path.read_text() + str(state["findings"]) + str(state["notices"])


def test_unconfirmed_scan_hint_is_a_notice_only():
    _, state = start()
    assert [n for n in state["notices"] if "repository.py:12" in n]
    assert not [f for f in state["findings"] if f["file"] == "app/repository.py" and f["line"] == 12]


def test_reviews_run_in_parallel(monkeypatch):
    order, working = [], security_client.request_review

    async def slow(files, url):
        order.append("security start")
        await asyncio.sleep(0.3)
        order.append("security end")
        return await working(files, url)
    monkeypatch.setattr(security_client, "request_review", slow)
    original = workflow.standards.check
    monkeypatch.setattr(workflow.standards, "check", lambda *a: order.append("standards") or original(*a))
    start()
    assert order.index("standards") < order.index("security end")
