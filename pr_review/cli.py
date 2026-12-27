"""Review a pull request in the terminal. Run: python -m pr_review.cli pr-101"""
import argparse
import asyncio
import getpass

from pr_review.findings import Finding
from pr_review.services import security_agent
from pr_review.workflow import ReviewRun


async def main(pr_id: str) -> None:
    with security_agent() as url:
        run = ReviewRun(pr_id, security_url=url)
        state = await run.start()
        for i, f in enumerate(state.get("findings", [])):
            print(f"\n[{i}] {f['file']}:{f['line']} (found by {f['origin']})\n{Finding(**f).comment()}")
        for notice in state.get("notices", []):
            print("\nNote:", notice)
        if run.waiting:
            reply = input("\nPost which findings? Numbers separated by spaces, 'all', or Enter for none: ").strip()
            chosen = range(len(state["findings"])) if reply == "all" else [int(n) for n in reply.split() if n.isdigit()]
            done = await run.finish(list(chosen), getpass.getuser())
            print(f"Posted {len(done['posted'])} comment(s).")
        else:
            print("\nNothing to post.")
        print(f"Tokens: {run.llm.used}. Audit log: {run.audit.path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("pr_id")
    asyncio.run(main(parser.parse_args().pr_id))
