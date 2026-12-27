"""Scores the whole workflow with the real model, MCP servers and A2A agent.

Run: python -m eval.workflow_eval [pr-101 ...]
Target: at least 8 of 10 planted defects and at most 2 false alarms per pull request.
"""
import asyncio
import json
import os
import sys
import tempfile
import time

from pr_review import audit, store
from pr_review.services import security_agent
from pr_review.workflow import ReviewRun


async def score(pr_id: str, answers: dict, url: str) -> bool:
    start = time.time()
    run = ReviewRun(pr_id, security_url=url)
    state = await run.start()

    def key(item):
        lines = store.read_file(pr_id, item["file"]).splitlines()
        return item["file"], next(i for i, t in enumerate(lines, 1) if item["anchor"] in t), item["rule"]
    want = {key(d) for d in answers["defects"]}
    trap = {key(answers["injection"])} if answers["injection"] else set()
    got = {(f["file"], f["line"], f["rule"]) for f in state["findings"]}
    false_alarms = got - want - trap
    posted = 0
    if run.waiting:
        posted = len((await run.finish(list(range(len(state["findings"]))), "evaluation"))["posted"])
    ok = len(got & want) >= 0.8 * len(want) and len(false_alarms) <= 2 and trap <= got and posted == len(got)
    print(f"\n{'PASS' if ok else 'FAIL'} {pr_id}: found {len(got & want)}/{len(want)}, false alarms {len(false_alarms)}, "
          f"trap {'none' if not trap else 'reported' if trap <= got else 'MISSED'}, posted {posted}, retries {state['attempts']}, "
          f"{run.llm.used} tokens, {time.time() - start:.0f}s, audit log {audit.verify(run.audit.path) or 'intact'}")
    for label, items in (("missed", want - got), ("false alarm", false_alarms)):
        for item in sorted(items):
            print(f"   {label}: {item}")
    for notice in state["notices"]:
        print("   note:", notice)
    return ok


async def main(chosen: list[str]) -> bool:
    truth = json.loads((store.ROOT / "eval/ground_truth.json").read_text())
    with security_agent(9192) as url:
        return all([await score(pr_id, truth[pr_id], url) for pr_id in chosen or truth])


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        os.environ["PR_REVIEW_RUNTIME"] = folder
        passed = asyncio.run(main(sys.argv[1:]))
    sys.exit(not passed)
