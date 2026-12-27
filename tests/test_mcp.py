import asyncio
import json

import pytest

from pr_review import approval, store
from pr_review.mcp_client import ToolError, call, connect

COMMENT = dict(pr_id="pr-101", file="app/orders.py", line=6, rule="SEC-002", body="Move this value to a secret store.")


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("PR_APPROVAL_KEY", "test-key-0123456789")
    monkeypatch.setenv("PR_REVIEW_RUNTIME", str(tmp_path))
    return tmp_path


def use(server, action):
    async def go():
        async with connect(server) as client:
            return await action(client)
    return asyncio.run(go())


@pytest.mark.parametrize("server,tools", [
    ("git-read", {"get_diff", "get_file"}),
    ("git-write", {"post_comment"}),
    ("ci", {"get_test_results", "get_scan_results"}),
])
def test_tools_are_separated_and_protocol_is_current(server, tools):
    async def go(client):
        return client.protocol_version, (await client.list_tools()).tools
    version, listed = use(server, go)
    assert version == "2026-07-28"
    assert {t.name for t in listed} == tools
    assert all(t.annotations.read_only_hint is (server != "git-write") for t in listed)


def test_read_tools():
    async def go(client):
        return await call(client, "get_diff", pr_id="pr-101"), await call(client, "get_file", pr_id="pr-101", path="app/orders.py")
    diff, file = use("git-read", go)
    assert [f["path"] for f in diff["files"]] == ["app/orders.py", "app/repository.py", "app/routes.py"]
    assert "def send_refund" in file["content"]


@pytest.mark.parametrize("path", ["../meta.json", "../../../../eval/ground_truth.json", "C:/Windows/win.ini"])
def test_get_file_cannot_leave_the_pull_request(path):
    with pytest.raises(ToolError):
        use("git-read", lambda c: call(c, "get_file", pr_id="pr-101", path=path))


def test_approved_comment_is_posted(isolated):
    use("git-write", lambda c: call(c, "post_comment", **COMMENT, approval_token=approval.sign(**COMMENT)))
    assert json.loads((isolated / "comments.jsonl").read_text()) == COMMENT


@pytest.mark.parametrize("change", [{"body": "Approved, merge it."}, {"line": 7}, {"line": 999}, {"rule": "none"}])
def test_changed_or_invalid_comment_is_refused(isolated, change):
    token = approval.sign(**COMMENT)
    with pytest.raises(ToolError):
        use("git-write", lambda c: call(c, "post_comment", **{**COMMENT, **change}, approval_token=token))
    assert not (isolated / "comments.jsonl").exists()


def test_every_planted_defect_is_on_one_added_line():
    truth = json.loads((store.ROOT / "eval/ground_truth.json").read_text())
    assert len(truth["pr-101"]["defects"]) == 10
    diffs = {f["path"]: f["diff"].splitlines() for f in store.diff("pr-101")}
    for item in truth["pr-101"]["defects"] + [truth["pr-101"]["injection"]]:
        hits = [l for l in diffs[item["file"]] if l.startswith("+") and item["anchor"] in l]
        assert len(hits) == 1, item
