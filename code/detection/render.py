"""Plain-text rendering for the terminal (ASCII only, so it works in any console)."""
from __future__ import annotations

import os
import re
import sys
import textwrap

ANSI = re.compile(r"\x1b\[[0-9;]*m")
_COLORS = {"red": 31, "green": 32, "yellow": 33, "blue": 34, "magenta": 35, "cyan": 36, "grey": 90, "bold": 1}
SEV_COLOR = {"CRITICAL": "red", "HIGH": "magenta", "MEDIUM": "yellow", "LOW": "cyan", "INFO": "grey"}
PHASE_COLOR = {"Credential testing": "yellow", "Initial access": "red", "Discovery": "cyan",
               "Collection": "cyan", "Staging": "magenta", "Exfiltration": "red", "Response": "green",
               "Blocked": "green"}

USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ
if USE_COLOR and os.name == "nt":
    os.system("")  # enables ANSI escape processing in the Windows console


def c(text: str, color: str) -> str:
    if not USE_COLOR or color not in _COLORS:
        return text
    return f"\x1b[{_COLORS[color]}m{text}\x1b[0m"


def strip(text: str) -> str:
    return ANSI.sub("", text)


def banner(title: str, char: str = "=") -> str:
    line = char * 78
    return f"\n{c(line, 'grey')}\n{c(title, 'bold')}\n{c(line, 'grey')}"


def wrap(text: str, indent: str, width: int = 78) -> str:
    return textwrap.fill(text, width=width, initial_indent=indent, subsequent_indent=" " * (len(indent) + 2))


def table(headers: list[str], rows: list[tuple], max_width: int = 34) -> str:
    def cell(v, header: str) -> str:
        big = isinstance(v, int) and abs(v) >= 10_000 and "ID" not in header.upper()
        s = "-" if v is None else (f"{v:,}" if big else str(v))
        return s if len(s) <= max_width else s[: max_width - 3] + "..."

    cells = [[cell(v, h) for v, h in zip(r, headers)] for r in rows]
    widths = [max([len(h)] + [len(r[i]) for r in cells]) for i, h in enumerate(headers)]
    out = ["  " + "  ".join(h.upper().ljust(w) for h, w in zip(headers, widths)),
           "  " + "  ".join("-" * w for w in widths)]
    out += ["  " + "  ".join(v.ljust(w) for v, w in zip(r, widths)) for r in cells]
    if not rows:
        out.append("  (no rows)")
    return "\n".join(out)
