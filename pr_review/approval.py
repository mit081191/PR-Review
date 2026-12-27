"""Signed human approvals. The write server rejects any comment without one.

The signature covers the exact comment, so approved text cannot be changed
or reused for a different comment afterwards.
"""
import hashlib
import hmac
import json
import os


def _key() -> bytes:
    key = os.environ.get("PR_APPROVAL_KEY", "")
    if len(key) < 16:
        raise RuntimeError("PR_APPROVAL_KEY must be set to at least 16 characters")
    return key.encode()


def sign(pr_id: str, file: str, line: int, rule: str, body: str) -> str:
    message = json.dumps([pr_id, file, line, rule, body]).encode()
    return hmac.new(_key(), message, hashlib.sha256).hexdigest()


def verify(token: str, pr_id: str, file: str, line: int, rule: str, body: str) -> bool:
    return hmac.compare_digest(token.encode(), sign(pr_id, file, line, rule, body).encode())
