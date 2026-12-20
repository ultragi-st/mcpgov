"""Single-pass JSONC (JSON with comments and trailing commas) parser."""

from __future__ import annotations

import json
from typing import Any


def strip_jsonc(text: str) -> str:
    """Strip // and /* */ comments and trailing commas outside JSON strings.

    Preserves all newline characters so 1-based line numbers remain intact.
    """
    if text.startswith("\ufeff"):
        text = " " + text[1:]

    out: list[str] = []
    n = len(text)
    i = 0
    in_string = False
    last_comma_idx: int | None = None
    prev_token = ""

    while i < n:
        ch = text[i]

        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
                prev_token = '"'
            i += 1
            continue

        if ch == '"':
            in_string = True
            last_comma_idx = None
            out.append(ch)
            i += 1
            continue

        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] not in ("\n", "\r"):
                out.append(" ")
                i += 1
            continue

        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append(text[i] if text[i] in ("\n", "\r") else " ")
                i += 1
            continue

        if ch in (" ", "\t", "\n", "\r"):
            out.append(ch)
            i += 1
            continue

        if ch == ",":
            if last_comma_idx is None and prev_token not in ("", ",", "[", "{", ":"):
                last_comma_idx = len(out)
            else:
                last_comma_idx = None
            out.append(ch)
            prev_token = ","
            i += 1
            continue

        if ch in ("}", "]") and last_comma_idx is not None:
            out[last_comma_idx] = " "
            last_comma_idx = None
        else:
            last_comma_idx = None

        out.append(ch)
        prev_token = ch
        i += 1

    return "".join(out)


def loads_jsonc(text: str) -> Any:
    """Parse a JSON or JSONC string into Python objects."""
    return json.loads(strip_jsonc(text))
