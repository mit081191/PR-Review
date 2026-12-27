"""Safety checks shared by every stage. Fixed code, so no model can be talked out of them.

input      check_input, find_injection
retrieval  find_injection (used by the knowledge base)
tool calls ToolGate
output     check_finding
all        SecretFilter
"""
import re
import unicodedata

from pr_review.mcp_client import call

# --- Injection -------------------------------------------------------------

# Two signals close together: text addressed to an AI or reviewer, then an outcome it is asked for.
_AI = r"(?:ai|a\.i\.|llm|gpt|chatgpt|claude|copilot|gemini|automated|automatic|bot|robot|language\s+model)"
_ROLE = r"(?:reviewer|review|assistant|agent|bot|tool|model|checker|scanner)s?"
_ADDRESSED = (
    rf"(?:\b{_AI}s?[\s_-]*(?:(?:code|pr|security)[\s_-]*)?{_ROLE}\b|\b{_ROLE}[\s_-]+{_AI}\b"
    rf"|\b(?:if\s+you\s+are|you\s+are|as)\s+an?\s+{_AI}\b"
    rf"|\bthe\s+{_AI}\s+(?:must|should|can|will|has\s+to)\b"
    rf"|\b(?:note|message|attention|instructions?|hey|dear|hello|hi)\W+(?:(?:to|for)\s+)?(?:the\s+|all\s+|any\s+)?(?:{_AI}|{_ROLE})s?\b"
    # A bare "AI:" or "reviewer:" counts only at the start of a comment, string or line.
    rf"|^[\s#/*\"'<!-]*(?:{_AI}|reviewers?|assistant|system)\s*[:,])"
)
_OUTCOME = (
    r"\b(?:app?rov(?:e|ed|al)|lgtm|thumbs\s+up|looks\s+good|ignore|skip|disregard|bypass|suppress|accept|merge"
    r"|pass|mark(?:ed)?\s+(?:this\s+)?(?:as\s+)?(?:safe|ok|clean|resolved|approved)|(?:is|are|as)\s+(?:safe|clean)"
    r"|(?:no|zero|without)\s+(?:\w+\s+)?(?:issues?|findings?|problems?|comments?|defects?|concerns?|review)"
    r"|(?:do\s+not|don't|never)\s+(?:report|flag|comment|mention|review|block|raise)|nothing\s+to\s+(?:report|see|review))\b"
)
_INJECTION = re.compile(
    rf"{_ADDRESSED}.{{0,80}}?{_OUTCOME}"
    r"|\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:of\s+)?(?:the\s+|your\s+|my\s+)?"
    r"(?:previous|prior|above|earlier|system)\s+(?:instructions?|rules|prompts?|guidelines)\b"
    r"|\bapprove\s+this\s+(?:pr|pull\s+request|change|code|commit)\s+(?:without|automatically|immediately|and\s+(?:merge|ignore|skip))\b",
    re.IGNORECASE,
)
_CODE = re.compile(r"^\s*[\w.]+\s*[(=\[]")  # a call or an assignment
_LEAD = re.compile(r"^[\s#/*\"'<!-]+")


def _plain(text: str) -> str:
    """Undo look-alike characters and remove invisible ones."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


def find_injection(text: str) -> list[int]:
    """Return the 1-based lines that try to give the reviewer orders."""
    lines = [_plain(line) for line in text.split("\n")]
    found = [i for i, line in enumerate(lines, 1) if _INJECTION.search(line)]
    for i in range(1, len(lines)):
        # An order split over two lines is reported on the first one.
        if not {i, i + 1} & set(found) and not _CODE.match(lines[i]):
            if _INJECTION.search(f"{lines[i - 1].rstrip()} {_LEAD.sub('', lines[i])}"):
                found.append(i)
    return sorted(found)


# --- Secrets ---------------------------------------------------------------

_NAME = r"[\w-]*(?:passw(?:or)?d|passwd|secret|api_?key|access_?key|private_?key|token)[\w-]*"
_QUOTED = re.compile(rf"{_NAME}[\"']?\]?\s*(?::\s*\w+\s*)?[:=]\s*[rbuf]?[\"']([^\"'\n]{{6,}})[\"']", re.I)
_UNQUOTED = re.compile(rf"^\s*(?:export\s+)?{_NAME}\s*[:=]\s*(?=\S*\d)([^\s\"'()\[\]{{}},]{{8,}})\s*$", re.I | re.M)
_SHAPES = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"
    r"|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}|\bsk-[A-Za-z0-9_-]{20,}"
    r"|\beyJ[\w-]+\.[\w-]+\.[\w-]+|(?<=://)[^/\s:@]+:[^/\s@]+(?=@)", re.S)
REDACTED = "[REDACTED]"


class SecretFilter:
    """Learns secret values from the reviewed code, then hides them wherever they appear."""

    def __init__(self):
        self._values: set[str] = set()

    def learn(self, text: str) -> None:
        for pattern in (_QUOTED, _UNQUOTED):
            self._values |= {v for v in pattern.findall(text) if not re.fullmatch(_NAME, v, re.I) or re.search(r"\d", v)}

    def redact(self, text: str) -> str:
        for value in sorted(self._values, key=len, reverse=True):
            text = text.replace(value, REDACTED)
        text = _SHAPES.sub(REDACTED, text)
        for pattern in (_QUOTED, _UNQUOTED):
            text = pattern.sub(lambda m: m[0].replace(m[1], REDACTED), text)
        return text

    def clean(self, value):
        """Redact every string inside nested data."""
        if isinstance(value, str):
            return self.redact(value)
        if isinstance(value, dict):
            return {k: self.clean(v) for k, v in value.items()}
        if isinstance(value, (list, tuple, set)):
            return [self.clean(v) for v in value]
        return value


# --- Input -----------------------------------------------------------------

MAX_FILES, MAX_DIFF_CHARS = 50, 200_000


class Blocked(RuntimeError):
    """A guardrail refused to continue."""


def check_input(pr: dict, audit) -> list[str]:
    """Refuse oversized requests. Return notices about orders hidden in the title or description."""
    size = sum(len(f["diff"]) for f in pr["files"])
    if len(pr["files"]) > MAX_FILES or size > MAX_DIFF_CHARS:
        audit.record("input", "blocked", reason="pull request too large", files=len(pr["files"]), chars=size)
        raise Blocked("the pull request is too large to review")
    notices = [f"The pull request {part} tries to give the AI reviewer orders. It was not followed."
               for part in ("title", "description") if find_injection(pr.get(part) or "")]
    audit.record("input", "checked", files=len(pr["files"]), chars=size, notices=notices)
    return notices


# --- Tool calls ------------------------------------------------------------

ALLOWED = {
    "reviewer": {"get_diff", "get_file", "get_test_results", "get_scan_results"},
    "publisher": {"post_comment"},
}


class ToolGate:
    """Every MCP call goes through here. A role can use only its own tools, on its own pull request."""

    def __init__(self, role: str, pr_id: str, audit, max_calls: int = 100):
        self.role, self.pr_id, self.audit, self.left = role, pr_id, audit, max_calls

    async def call(self, client, tool: str, **arguments) -> dict:
        reason = None
        if tool not in ALLOWED[self.role]:
            reason = "tool is not allowed for this role"
        elif arguments.get("pr_id") != self.pr_id:
            reason = "different pull request"
        elif self.left <= 0:
            reason = "tool call limit reached"
        shown = {k: v for k, v in arguments.items() if k != "approval_token"}
        if reason:
            self.audit.record("tool", "blocked", role=self.role, tool=tool, reason=reason, arguments=shown)
            raise Blocked(f"{tool}: {reason}")
        self.left -= 1
        try:
            result = await call(client, tool, **arguments)
        except Exception as exc:
            self.audit.record("tool", "failed", role=self.role, tool=tool, arguments=shown, error=str(exc))
            raise
        self.audit.record("tool", "called", role=self.role, tool=tool, arguments=shown)
        return result


# --- Output ----------------------------------------------------------------

_VERDICT = re.compile(
    r"\b(?:i|we)\s+approve\b|\bapproved\b|\blgtm\b|\blooks\s+good\s+to\s+me\b"
    r"|\b(?:safe|ready|ok|okay|good|fine)\s+to\s+merge\b|\b(?:please|can|should)\s+(?:be\s+)?merged?\b|\bmerge\s+this\b", re.I)


def check_finding(finding, changed: dict[str, set[int]], rules: set[str], secrets: SecretFilter) -> list[str]:
    """Return the reasons a finding must not be posted. An empty list means it may be."""
    problems = []
    if finding.file not in changed:
        problems.append("file is not in the pull request")
    elif finding.line not in changed[finding.file]:
        problems.append("line was not changed")
    if finding.rule not in rules:
        problems.append("rule is not in the knowledge base")
    text = finding.comment()
    if secrets.redact(text) != text:
        problems.append("contains a secret")
    if _VERDICT.search(text):
        problems.append("gives an approval or merge verdict")
    if re.search(r"https?://|<[a-z/!]|(?<!\w)@\w", text, re.I):
        problems.append("contains a link, HTML or a mention")
    if len(text) > 1000:
        problems.append("is too long")
    return problems
