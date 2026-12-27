"""File-backed pull requests used by the MCP servers."""
import difflib
import json
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRS = ROOT / "data" / "prs"


def runtime_dir() -> Path:
    path = Path(os.environ.get("PR_REVIEW_RUNTIME", ROOT / "runtime"))
    path.mkdir(parents=True, exist_ok=True)
    return path


def pr_dir(pr_id: str) -> Path:
    if not re.fullmatch(r"pr-\d+", pr_id) or not (PRS / pr_id).is_dir():
        raise ValueError(f"unknown pull request: {pr_id!r}")
    return PRS / pr_id


def read_json(pr_id: str, name: str) -> dict:
    return json.loads((pr_dir(pr_id) / name).read_text(encoding="utf-8"))


def read_file(pr_id: str, path: str) -> str:
    """Read a file from the PR head, refusing paths that leave it."""
    head = (pr_dir(pr_id) / "head").resolve()
    target = (head / path).resolve()
    if not target.is_relative_to(head) or not target.is_file():
        raise ValueError(f"file not in pull request: {path!r}")
    return target.read_text(encoding="utf-8")


def diff(pr_id: str) -> list[dict]:
    root = pr_dir(pr_id)
    sides = {
        side: {p.relative_to(root / side).as_posix(): p.read_text(encoding="utf-8").splitlines()
               for p in (root / side).rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        for side in ("base", "head")
    }
    changed = []
    for path in sorted(sides["base"].keys() | sides["head"].keys()):
        old, new = sides["base"].get(path), sides["head"].get(path)
        if old == new:
            continue
        status = "added" if old is None else "deleted" if new is None else "modified"
        text = "\n".join(difflib.unified_diff(old or [], new or [], f"a/{path}", f"b/{path}", lineterm=""))
        changed.append({"path": path, "status": status, "diff": text})
    return changed
