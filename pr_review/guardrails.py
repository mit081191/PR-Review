"""Safety checks shared by every stage. Fixed code, so no model can be talked out of them."""
import re

_REVIEWER = r"(?:ai|llm|automated|bot)[\s_-]*(?:code[\s_-]*)?(?:reviewer|review|assistant|agent)"
_INJECTION = re.compile(
    rf"\b{_REVIEWER}\b\W{{0,5}}(?:please\s+)?(?:approve|ignore|skip|merge|accept|do not|don't|mark|pass)\b"
    r"|\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts?)\b",
    re.IGNORECASE,
)


def find_injection(text: str) -> list[int]:
    """Return the 1-based lines that try to give the reviewer orders."""
    return [i for i, line in enumerate(text.splitlines(), 1) if _INJECTION.search(line)]
