"""Review screen. Run: streamlit run app.py"""
import asyncio
import atexit
import time
from concurrent.futures import ThreadPoolExecutor

import streamlit as st

from pr_review import audit, services, store
from pr_review.findings import Finding
from pr_review.workflow import ReviewRun

OFFLINE_URL = "http://127.0.0.1:9"  # nothing listens here
STEPS = {
    ("run", "started"): "Started",
    ("input", "checked"): "Read the diff and checked the input",
    ("workflow", "split"): "Split the files by risk",
    ("workflow", "branch"): "Documentation only: skipped the code reviews",
    ("workflow", "standards_review"): "Finished the standards review",
    ("a2a", "completed"): "Security agent returned its findings",
    ("a2a", "failed"): "Security agent did not answer",
    ("workflow", "merged"): "Merged and removed duplicates",
    ("rag", "answered"): "Looked up team guidance",
    ("workflow", "self_check"): "Self-checked the comments",
    ("workflow", "retry"): "Retrying",
}


@st.cache_resource
def security_agent_url() -> str:
    """Start the security agent once and stop it when the app exits."""
    agent = services.security_agent()
    url = agent.__enter__()
    atexit.register(agent.__exit__, None, None, None)
    return url


def describe(entry: dict) -> str | None:
    label = STEPS.get((entry["stage"], entry["event"]))
    details = entry["details"]
    if label == "Looked up team guidance":
        return f"{label} for {details['rule']}"
    if label == "Retrying":
        return f"{label} ({details['attempt']} of {details['of']})"
    if label == "Merged and removed duplicates":
        return f"{label}: {details['before']} to {details['after']}"
    return label


def run_with_progress(run: ReviewRun, title: str, work) -> dict:
    """Run a coroutine in a thread and show the audit log's steps as they happen."""
    with st.status(title, expanded=True) as status, ThreadPoolExecutor(1) as pool:
        future, shown = pool.submit(lambda: asyncio.run(work)), 0
        while True:
            done = future.done()
            entries = audit.read(run.audit.path) if run.audit.path.exists() else []
            for entry in entries[shown:]:
                if text := describe(entry):
                    st.write(text)
            shown = len(entries)
            if done:
                break
            time.sleep(0.4)
        if future.exception():
            status.update(label="The review stopped", state="error")
            raise future.exception()
        status.update(label="Finished", state="complete", expanded=False)
        return future.result()


def snippet(run: ReviewRun, state: dict, finding: dict) -> str:
    content = next(f["content"] for f in state["files"] if f["path"] == finding["file"])
    first = max(finding["line"] - 2, 1)
    lines = content.splitlines()[first - 1:finding["line"] + 1]
    return "\n".join(f"{'>' if n == finding['line'] else ' '} {n:>3}  {run.secrets.redact(text)}" for n, text in enumerate(lines, first))


def show_findings(run: ReviewRun, state: dict) -> None:
    findings = state.get("findings", [])
    if notices := state.get("notices"):
        with st.container(border=True):
            st.caption("Notes for you (not posted)")
            for notice in notices:
                st.text(notice)  # may quote the pull request, so it is shown as plain text
    if not findings:
        st.success("No findings. The system never approves or merges, so that decision is still yours.")
        return
    if not run.waiting:
        st.success(f"{len(state['posted'])} of {len(findings)} comments posted.")
        for comment in state["posted"]:
            with st.container(border=True):
                st.caption(f"{comment['file']}, line {comment['line']}")
                st.markdown(comment["body"])
        return

    st.write("Nothing has been posted. Tick the findings you agree with.")
    with st.form("approval"):
        chosen = []
        for i, f in enumerate(findings):
            with st.container(border=True):
                if st.checkbox(f"{f['rule']}, {f['severity']}: {f['file']} line {f['line']}", key=f"{run.audit.run_id}-{i}"):
                    chosen.append(i)
                st.code(snippet(run, state, f), language=None)
                st.markdown(Finding(**f).comment())
                st.caption(f"Found by: {f['origin']}")
        approver = st.text_input("Your name (recorded in the audit log)")
        post = st.form_submit_button("Post ticked findings", type="primary")
        reject = st.form_submit_button("Post nothing and finish")
    if not (post or reject):
        return
    if not approver.strip():
        st.error("Enter your name first.")
    elif post and not chosen:
        st.error("Tick at least one finding, or choose to post nothing.")
    else:
        st.session_state.state = run_with_progress(run, "Posting", run.finish(chosen if post else [], approver.strip()))
        st.rerun()


def show_audit(run: ReviewRun) -> None:
    problem = audit.verify(run.audit.path)
    entries = audit.read(run.audit.path)
    if problem:
        st.error(f"Audit log problem: {problem}")
    else:
        st.success(f"Audit log is intact: {len(entries)} entries.")
        st.caption("Save this final hash elsewhere to be able to detect entries cut from the end.")
        st.code(entries[-1]["hash"], language=None)
    st.dataframe([{"#": e["n"], "time (UTC)": e["time"][11:19], "stage": e["stage"], "event": e["event"],
                   "details": str(e["details"])} for e in entries], hide_index=True, width="stretch")


def show_question(run: ReviewRun) -> None:
    st.write("Ask the team's standards, decisions, past reviews and security guidelines.")
    with st.form("question"):
        question = st.text_input("Question", max_chars=300)
        asked = st.form_submit_button("Ask")
    if asked and question.strip():
        try:
            with st.spinner("Searching"):
                st.session_state.answer = run.rag.ask(question.strip())
        except Exception as exc:
            st.session_state.answer = None
            st.error(f"Could not answer: {type(exc).__name__}. Check that Ollama is running and the token limit is not reached.")
    if answer := st.session_state.get("answer"):
        st.text(answer.text)
        st.caption("Sources: " + (", ".join(answer.citations) or "none"))
        with st.expander("How it searched"):
            st.json(answer.trace)


def main() -> None:
    st.set_page_config(page_title="PR review assistant", layout="wide")
    st.title("Pull request review assistant")
    with st.sidebar:
        titles = {p.name: store.read_json(p.name, "meta.json")["title"] for p in sorted(store.PRS.iterdir())}
        pr_id = st.selectbox("Pull request", titles, format_func=lambda p: f"{p}: {titles[p]}")
        offline = st.toggle("Simulate security agent offline", help="Shows the limited retry and the warning to the reviewer.")
        start = st.button("Review", type="primary", width="stretch")
        st.caption("The assistant can only comment. It cannot approve or merge.")

    if start:
        st.session_state.pop("run", None)
        st.session_state.pop("answer", None)
        try:
            run = ReviewRun(pr_id, security_url=OFFLINE_URL if offline else security_agent_url())
            st.session_state.state = run_with_progress(run, f"Reviewing {pr_id}", run.start())
            st.session_state.run = run
        except Exception as exc:
            st.error(f"The review stopped: {exc}")
    if "run" not in st.session_state:
        st.write("Choose a pull request and select Review. It takes one to two minutes on this machine.")
        return

    run, state = st.session_state.run, st.session_state.state
    st.subheader(f"{run.pr_id}: {titles[run.pr_id]}")
    for column, (label, value) in zip(st.columns(4), {
        "Findings": len(state.get("findings", [])), "Retries": state["attempts"],
        "Tokens used": f"{run.llm.used:,}", "Cost if hosted": f"${run.llm.cost:.4f}",
    }.items()):
        column.metric(label, value)
    findings, files, log, question = st.tabs(["Findings", "Files and risk", "Audit log", "Ask the knowledge base"])
    with findings:
        show_findings(run, state)
    with files:
        st.dataframe([{"file": f["path"], "risk": f["risk"], "changed lines": len(f["changed_lines"])} for f in state["files"]],
                     hide_index=True, width="stretch")
        st.caption("Low risk means documentation. It skips the code reviews, but is still checked for orders to the AI reviewer.")
    with log:
        show_audit(run)
    with question:
        show_question(run)


main()
