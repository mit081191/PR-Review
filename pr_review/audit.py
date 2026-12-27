"""Audit log with one JSON line per event and one file per run.

Each entry stores the hash of the entry before it, so an edited, removed or
reordered entry is detected. Lines cut from the end are detected only when the
final hash is compared with one saved elsewhere.

Check a file: python -m pr_review.audit runtime/audit/<run>.jsonl
"""
import hashlib
import json
import sys
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from pr_review.store import runtime_dir

START = "0" * 64


def _hash(entry: dict) -> str:
    return hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()


class AuditLog:
    def __init__(self, secrets, run_id: str | None = None):
        self.run_id = run_id or f"{datetime.now(timezone.utc):%Y%m%dT%H%M%S}-{uuid.uuid4().hex[:8]}"
        self.path = runtime_dir() / "audit" / f"{self.run_id}.jsonl"
        self.path.parent.mkdir(exist_ok=True)
        self._secrets, self._lock = secrets, threading.Lock()
        entries = read(self.path) if self.path.exists() else []  # a run may resume after human approval
        self.last_hash, self._count = (entries[-1]["hash"], len(entries)) if entries else (START, 0)

    def record(self, stage: str, event: str, **details) -> None:
        with self._lock:  # review and security checks run in parallel
            self._count += 1
            entry = {"n": self._count, "time": datetime.now(timezone.utc).isoformat(), "run": self.run_id,
                     "stage": stage, "event": event, "details": self._secrets.clean(details), "previous": self.last_hash}
            entry["hash"] = self.last_hash = _hash(entry)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")


def read(path: Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()]


def verify(path: Path) -> str | None:
    """Return None if the chain is intact, or a description of the first problem."""
    previous = START
    try:
        for n, entry in enumerate(read(path), 1):
            stored = entry.pop("hash")
            if entry["previous"] != previous or entry["n"] != n or _hash(entry) != stored:
                return f"entry {n} was changed, removed or reordered"
            previous = stored
    except (ValueError, KeyError, TypeError):
        return "the log is damaged"
    return None


if __name__ == "__main__":
    problem = verify(Path(sys.argv[1]))
    print(problem or "audit log is intact")
    sys.exit(bool(problem))
