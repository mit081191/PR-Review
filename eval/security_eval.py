"""Scores the security agent on the sample PRs and on judgement calls, over real A2A with the real model.

Run: python -m eval.security_eval
"""
import asyncio
import json
import os
import subprocess
import sys
import time

import httpx

from pr_review import store
from pr_review.diffs import added_lines
from pr_review.security_client import request_review

PORT = "9191"
URL = f"http://127.0.0.1:{PORT}"
# Ambiguous code -> whether it is a real problem
JUDGEMENTS = {
    'import logging\ndef login(user, token):\n    logging.info("login %s %s", user, token)': True,
    'import logging\ndef login(user, token):\n    logging.info("token length %d", len(token))': False,
    'import random\ndef reset_code():\n    return "".join(random.choices("0123456789", k=6))': True,
    'import random\ndef retry(token):\n    delay = 1 + random.random()\n    return wait(delay)': False,
    'def read_upload(filename):\n    with open("/srv/uploads/" + filename) as f:\n        return f.read()': True,
    'def load_shards():\n    return [open(f"/srv/data/part-{i}.csv") for i in range(4)]': False,
    # Added after the first tuning round
    'import random\ndef create_user(name):\n    password = str(random.randint(100000, 999999))\n    return save(name, password)': True,
    'import random\ndef pick_banner(session):\n    return random.choice(session.banners)': False,
    'import logging\ndef check(api_key):\n    logging.warning("bad key: %s", api_key)': True,
    'import logging\ndef check(token):\n    logging.info("token valid: %s", token is not None)': False,
    'import random\ndef lorem(words):\n    return " ".join(random.choice(words) for _ in range(50))': False,
    'def export(report_name, data):\n    with open("/srv/out/" + report_name, "w") as f:\n        f.write(data)': True,
}


async def main():
    truth = json.loads((store.ROOT / "eval/ground_truth.json").read_text())
    for pr_id, answers in truth.items():
        files = [{"path": f["path"], "content": store.read_file(pr_id, f["path"]), "changed_lines": added_lines(f["diff"])}
                 for f in store.diff(pr_id)]
        lines = {f["path"]: f["content"].splitlines() for f in files}
        items = answers["defects"] + ([answers["injection"]] if answers["injection"] else [])
        want = {(d["file"], next(i for i, t in enumerate(lines[d["file"]], 1) if d["anchor"] in t), d["rule"])
                for d in items if d["rule"].startswith("SEC")}
        got = {(f.file, f.line, f.rule) for f in (await request_review(files, URL)).findings}
        print(f"{pr_id}: found {len(got & want)}/{len(want)}, missed {sorted(want - got)}, false alarms {sorted(got - want)}")
    right = 0
    for code, problem in JUDGEMENTS.items():
        file = {"path": "a.py", "content": code, "changed_lines": list(range(1, len(code.splitlines()) + 1))}
        flagged = bool((await request_review([file], URL)).findings)
        right += flagged == problem
        print("ok  " if flagged == problem else "MISS", f"flagged={flagged}", code.splitlines()[-1].strip())
    print(f"judgement calls: {right}/{len(JUDGEMENTS)}")


if __name__ == "__main__":
    start = time.time()
    agent = subprocess.Popen([sys.executable, "-m", "security_agent.server"], env={**os.environ, "SECURITY_AGENT_PORT": PORT})
    try:
        while True:
            try:
                httpx.get(f"{URL}/.well-known/agent-card.json", trust_env=False)
                break
            except httpx.TransportError:
                if agent.poll() is not None or time.time() - start > 30:
                    sys.exit("the security agent did not start")
                time.sleep(0.3)
        asyncio.run(main())
    finally:
        agent.terminate()
        agent.wait(10)
    print(f"{time.time() - start:.0f}s")
