import json
from contextlib import contextmanager

import pytest
from streamlit.testing.v1 import AppTest

from pr_review import security_client, services, store, workflow
from pr_review.security_client import SecurityAgentError, SecurityReport
from security_agent.reviewer import review
from tests.test_workflow import Model

SECRET = "Harbor-Lantern-4471"


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("PR_REVIEW_RUNTIME", str(tmp_path))
    monkeypatch.setenv("PR_APPROVAL_KEY", "test-key-0123456789")

    async def agent(files, url):
        if url != "fake":
            raise SecurityAgentError("offline")
        return SecurityReport(task_id="t", **review(files, Model()))

    @contextmanager
    def service():
        yield "fake"
    monkeypatch.setattr(security_client, "request_review", agent)
    monkeypatch.setattr(services, "security_agent", service)
    monkeypatch.setattr(workflow, "LLM", lambda **_: Model())


def open_review(pr_id, offline=False):
    app = AppTest.from_file(str(store.ROOT / "app.py"), default_timeout=60).run()
    app.selectbox[0].set_value(pr_id)
    if offline:
        app.toggle[0].set_value(True)
    app.button[0].click().run()
    assert not app.exception
    return app


def press(app, label):
    next(b for b in app.button if b.label == label).click()
    app.run()
    assert not app.exception
    return app


def posted(tmp_path):
    file = tmp_path / "comments.jsonl"
    return [json.loads(line) for line in file.read_text().splitlines()] if file.exists() else []


def test_only_ticked_findings_are_posted_and_name_is_required(tmp_path):
    app = open_review("pr-101")
    assert len(app.checkbox) == 11 and not any(c.value for c in app.checkbox)
    assert SECRET not in str([c.value for c in app.code]) + str([m.value for m in app.markdown])
    app.checkbox[1].check()
    press(app, "Post ticked findings")
    assert "name" in app.error[0].value and posted(tmp_path) == []
    next(t for t in app.text_input if t.label.startswith("Your name")).set_value("Tester")
    press(app, "Post ticked findings")
    assert len(posted(tmp_path)) == 1 and not app.checkbox
    assert any("1 of 11" in s.value for s in app.success)


def test_offline_agent_shows_retries_and_a_warning():
    app = open_review("pr-101", offline=True)
    assert next(m.value for m in app.metric if m.label == "Retries") == "2"
    assert any("security review did not complete" in t.value for t in app.text)


def test_clean_pull_request_has_nothing_to_approve():
    app = open_review("pr-102")
    assert not app.checkbox and any("No findings" in s.value for s in app.success)
