"""Helpers for unified diffs."""
import re


def added_lines(diff: str) -> list[int]:
    """Line numbers in the new file that the diff adds or changes."""
    lines, current, inside = [], 0, False
    for text in diff.splitlines():
        if hunk := re.match(r"@@ -\d+(?:,\d+)? \+(\d+)", text):
            current, inside = int(hunk[1]), True
        elif inside and text.startswith("+"):
            lines.append(current)
            current += 1
        elif inside and not text.startswith(("-", "\\")):
            current += 1
    return lines
