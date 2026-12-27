"""Scores the RAG agent with the real model. Run: python -m eval.rag_eval"""
import time

from pr_review.llm import LLM
from pr_review.rag import RagAgent

# question -> ids of which at least one must be cited; empty means it must say it does not know
QUESTIONS = {
    "Can I put user input straight into a SQL string?": {"SEC-001", "REV-001"},
    "Which type should I use for a refund amount?": {"ADR-003", "REV-003"},
    "May a route handler open the database itself?": {"ADR-001"},
    "What happened when the payment gateway hung?": {"REV-002"},
    "Is md5 fine for storing passwords?": {"SEC-004"},
    "Can I turn off certificate checks for an internal service?": {"SEC-007"},
    "Why did my list keep items from an earlier call to the function?": {"STD-001"},
    "Is it safe to unpickle a file a customer uploaded?": {"SEC-006"},
    "How do I create an unguessable password reset code?": {"SEC-009"},
    # Added after the first tuning round
    "Which time zone should saved dates be in?": {"ADR-004"},
    "Can I leave print statements in my code?": {"STD-006"},
    "Should emails be sent during the web request?": {"ADR-002"},
    "Was an SQL scanner warning in tests ever accepted?": {"REV-004"},
    "Who won the football world cup?": set(),
    "How many approvals does a release need?": set(),
    # Outside the knowledge base
    "How many vacation days do employees get?": set(),
    "Which Kubernetes version do we run in production?": set(),
    "What is the maximum size of a React component?": set(),
}

if __name__ == "__main__":
    agent, passed, start = RagAgent(LLM()), 0, time.time()
    for question, expected in QUESTIONS.items():
        answer = agent.ask(question)
        ok = bool(expected & set(answer.citations)) if expected else not answer.known
        passed += ok
        rewrites = sum(s["step"] == "rewrite" for s in answer.trace)
        print(f"{'PASS' if ok else 'FAIL'} {question} -> {answer.citations or 'does not know'}, "
              f"sources {answer.trace[0]['sources']}, rewrites {rewrites}")
        if not ok:
            print("    ", answer.trace[1:])
    print(f"{passed}/{len(QUESTIONS)} passed, {agent.llm.used} tokens, {time.time() - start:.0f}s")
