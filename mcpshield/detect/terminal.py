"""Terminal escape codes: text a model reads but a human never sees.

Trail of Bits showed (April 2025) that ANSI escape sequences in tool
descriptions and results can hide instructions from the person watching a
terminal client: text coloured invisible, a cursor moved back to print over
it, the screen cleared, or a hyperlink whose visible address differs from its
target (OSC 8). The model still receives every character.

MCPShield treats them as follows:

* in a **tool definition** (no honest description needs to move a cursor):
  a poisoning finding, malicious for anything beyond colour;
* in a **tool result**: an injection finding, and the codes are always
  stripped from what the client receives, so the model and the human read the
  same text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

#: CSI (ESC [ ... final byte), OSC (ESC ] ... BEL or ST), the 8-bit CSI/OSC
#: forms, and the remaining two-character escapes.
_ESC_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"  # CSI: colours (SGR), cursor moves, erase
    r"|\x9b[0-?]*[ -/]*[@-~]"  # 8-bit CSI
    r"|(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"  # OSC: hyperlinks, titles
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\)?"  # DCS / SOS / PM / APC strings
    r"|\x1b[@-Z\\-_]"  # other two-character escapes
)
_SGR_RE = re.compile(r"^(?:\x1b\[|\x9b)[0-9;:]*m$")


@dataclass(frozen=True)
class Escapes:
    total: int
    #: kinds found: "colour", "cursor", "erase", "hyperlink", "other"
    kinds: frozenset[str]
    #: a short, printable sample of the first dangerous sequence
    sample: str

    @property
    def dangerous(self) -> bool:
        """Anything beyond colour can hide or rewrite text on screen."""
        return bool(self.kinds - {"colour"})


def _kind(seq: str) -> str:
    if _SGR_RE.match(seq):
        return "colour"
    if seq.startswith(("\x1b]8;", "\x9d8;")):
        return "hyperlink"
    if seq[:2] in ("\x1b[", "\x9b") or seq.startswith("\x9b"):
        final = seq[-1]
        if final in "JK":
            return "erase"
        if final in "ABCDEFGHfsu":
            return "cursor"
    return "other"


def scan(text: str) -> Escapes | None:
    if "\x1b" not in text and "\x9b" not in text and "\x9d" not in text:
        return None
    kinds: set[str] = set()
    total = 0
    sample = ""
    for m in _ESC_RE.finditer(text):
        total += 1
        k = _kind(m.group())
        kinds.add(k)
        if not sample and k != "colour":
            sample = m.group().encode("unicode_escape").decode("ascii")[:40]
    if total == 0:
        return None
    return Escapes(total, frozenset(kinds), sample)


def strip(text: str) -> str:
    """Remove every terminal escape sequence (and stray ESC bytes)."""
    if "\x1b" not in text and "\x9b" not in text and "\x9d" not in text:
        return text
    return _ESC_RE.sub("", text).replace("\x1b", "")
