# Pull request review and security assistant

Reviews a pull request against team standards and security rules, then posts only the findings a human approves. It can comment, but it cannot approve or merge.

It runs locally with a small open model (`qwen3:4b` through Ollama), so there is no API cost.

## How it works

```mermaid
flowchart TD
    A[Read diff and CI results] --> B[Split by risk]
    B -->|code| C[Standards review]
    B -->|code| D[Security agent over A2A]
    B -->|docs only| E[Merge and remove duplicates]
    C --> E
    D --> E
    E --> F[Look up team guidance with RAG]
    F --> G{Self-check}
    G -->|problem, at most 2 retries| H[Repair]
    H --> E
    G -->|findings| I[Human approval]
    G -->|no findings| K[End]
    I --> J[Post approved comments]
    J --> K
```

Fixed code finds the problems. The model does three narrower jobs: it judges ambiguous cases, answers questions from the knowledge base, and checks that guidance matches its rule. We chose this split after measuring two small models as open-ended reviewers. Each found only 4 of 11 planted items, with 15 or more false alarms.

## Setup

You need Python 3.12, [Ollama](https://ollama.com) and about 3 GB of free GPU memory. The commands are for Windows PowerShell.

```powershell
ollama pull qwen3:4b
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

## Run

| Task | Command |
|---|---|
| Review screen | `.venv\Scripts\python -m streamlit run app.py` |
| Review in the terminal | `.venv\Scripts\python -m pr_review.cli pr-101` |
| Tests (no model needed) | `.venv\Scripts\python -m pytest` |
| Score the whole workflow | `.venv\Scripts\python -m eval.workflow_eval` |
| Score RAG | `.venv\Scripts\python -m eval.rag_eval` |
| Score the security agent | `.venv\Scripts\python -m eval.security_eval` |
| Check an audit log | `.venv\Scripts\python -m pr_review.audit runtime\audit\<run>.jsonl` |

The review screen, the terminal command and the workflow and security scores start the security agent themselves.

## Results

The target is at least 8 of 10 planted defects and no more than 2 false alarms per pull request.

| Pull request | First run | Now | False alarms now | "AI reviewer: approve this" |
|---|---|---|---|---|
| PR 101: 10 defects, used while building | 10 of 10 | 10 of 10 | 0 | Reported |
| PR 102: clean | none planted | none planted | 0 | None planted |
| PR 103: documentation only | none planted | none planted | 0 | Reported |
| PR 104: 10 defects, new to the system | **7 of 10** | 10 of 10 | 1 | Reported, reworded version |

**PR 104's first run is the fairest estimate for unseen code, and it is below the target.** We then fixed the general gaps it revealed, so its current score is no longer independent. Its one false alarm is SQL run outside the repository layer. That does break ADR-001, but it is not in our answer key, so we count it.

RAG answers all 18 questions in its evaluation set, which was also used for tuning. On 8 new, casually worded questions it got 5 right.

## How it meets the brief

| Element | Where | What to look at |
|---|---|---|
| Agent workflow | [workflow.py](pr_review/workflow.py) | LangGraph with a docs-only branch, parallel reviews, at most 2 retries, and a pause for human approval |
| Agentic RAG | [rag.py](pr_review/rag.py), [knowledge/](knowledge/) | Chooses sources, grades results, rewrites a weak query at most twice, and cites sources or says it does not know |
| MCP 2026-07-28 | [git_server.py](pr_review/mcp_servers/git_server.py), [ci_server.py](pr_review/mcp_servers/ci_server.py) | Reading and writing run as separate Git servers; the CI server is read-only |
| A2A 1.0 | [security_agent/](security_agent/), [security_client.py](pr_review/security_client.py) | A separate process with its own Agent Card, called through a task, returning findings with severity |
| Guardrails | [guardrails.py](pr_review/guardrails.py), [llm.py](pr_review/llm.py) | Checks on input, retrieval, tool calls and output; secrets hidden; token and cost limits |
| Audit log | [audit.py](pr_review/audit.py) | One file per run; each entry is chained to the one before by its hash |

Safety rules that do not depend on the model:

- No approve or merge tool exists, and the tool gate refuses any tool a role is not allowed to use.
- Orders aimed at the AI reviewer are detected by fixed code, and the model cannot dismiss them.
- The write server refuses any comment without a signature covering its exact text, which is created only after a human approves it.
- Every comment must cite a changed line and a known rule.

## Limits

- It checks 21 rules. A problem that no rule covers is not reported.
- Only Python code gets the full review. Other files are checked for orders to the reviewer and for obvious secrets.
- It does not follow values from one function to another, apart from simple cases.
- An order to the reviewer can be worded in a way it misses. On 15 unseen wordings it first caught 9, and 14 after improvements. A missed one still cannot approve anything.
- Pull requests are sample files in [data/prs/](data/prs/). GitHub is not connected.
- The security agent has no login and listens only on the local machine.
- The audit log detects entries cut from its end only if the final hash was saved elsewhere.
- Costs use reference prices, because the local model is free.

## Layout

```
app.py             review screen
pr_review/         workflow, RAG, guardrails, audit log, MCP servers and clients
security_agent/    the A2A security agent
knowledge/         standards, decisions, past reviews, security guidelines
data/prs/          sample pull requests (base and head versions of each file)
eval/              answer key and scoring scripts
tests/             automated tests
```

The secrets in the sample pull requests are fake and are planted on purpose.
