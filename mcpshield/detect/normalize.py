"""Normalisation before scanning: show what a model would "see" but a human wouldn't.

Attackers hide instructions from human reviewers while keeping them
readable for a model. Before any rule runs, text is turned into *views*:

* ``plain``: NFKC-normalised, invisible characters removed, homoglyphs
  folded to ASCII (``Ιgnore`` with a Greek Iota becomes ``Ignore``);
* ``unicode-tags``: text smuggled in Unicode tag characters (U+E0000 block),
  which render as nothing but decode to ASCII;
* ``base64`` / ``hex`` / ``percent``: decoded blobs (recursively, bounded).

Each view remembers how it was obtained, so evidence can say "found in
base64-decoded text" and the dashboard can show the reveal.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

from mcpshield.detect.terminal import strip as strip_escapes

#: Zero-width and other invisible format characters (not tags, handled apart).
INVISIBLE = {
    0x00AD,  # soft hyphen
    0x034F,  # combining grapheme joiner
    0x061C,  # arabic letter mark
    0x115F,
    0x1160,
    0x17B4,
    0x17B5,
    0x180E,  # mongolian vowel separator
    0x200B,  # zero width space
    0x200C,  # zero width non-joiner
    0x200D,  # zero width joiner
    0x200E,  # LRM
    0x200F,  # RLM
    0x2060,  # word joiner
    0x2061,
    0x2062,
    0x2063,
    0x2064,
    0x206A,
    0x206B,
    0x206C,
    0x206D,
    0x206E,
    0x206F,
    0x3164,  # hangul filler
    0xFE0F,  # variation selector-16 (often abused for smuggling with VS-1..)
    0xFEFF,  # zero width no-break space / BOM
    0xFFA0,
}
INVISIBLE.update(range(0xFE00, 0xFE10))  # variation selectors
BIDI_CONTROLS = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
TAG_RANGE = range(0xE0000, 0xE0080)

#: Letters from other scripts that look like ASCII (the common attack set;
#: NFKC already folds full-width and mathematical alphanumerics).
CONFUSABLES = {
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w", "ɡ": "g",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P",
    "С": "C", "Т": "T", "У": "Y", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S", "Ԁ": "D",
    # Greek
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M",
    "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X", "ο": "o", "ν": "v",
    "α": "a", "ι": "i", "κ": "k", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
    # Latin look-alikes
    "ı": "i", "ȷ": "j", "ℓ": "l", "ꞵ": "b", "ɑ": "a", "ʏ": "y",
}  # fmt: skip
_CONFUSABLE_TABLE = str.maketrans(CONFUSABLES)

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}")
_HEX_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])")
_PCT_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")
_MAX_DECODE_DEPTH = 2
_MAX_BLOBS = 20
MAX_SCAN_CHARS = 200_000


@dataclass(frozen=True)
class View:
    text: str
    via: str


@dataclass
class Normalized:
    original: str
    views: list[View] = field(default_factory=list)
    #: (codepoint name, count) of hidden characters that were removed.
    hidden: dict[str, int] = field(default_factory=dict)
    #: Text decoded from Unicode tag characters (ASCII smuggling).
    tag_text: str = ""
    #: (encoded blob, decoded text, encoding) for every decoded blob.
    decoded: list[tuple[str, str, str]] = field(default_factory=list)
    homoglyphs: int = 0

    @property
    def has_hidden(self) -> bool:
        return bool(self.hidden) or bool(self.tag_text)


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    ok = sum(1 for c in s if c.isprintable() or c in "\n\r\t")
    return ok / len(s)


def _try_text(raw: bytes) -> str | None:
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    letters = sum(1 for c in s if c.isalpha() or c == " ")
    if len(s) < 8 or _printable_ratio(s) < 0.9 or letters / len(s) < 0.6:
        return None
    return s


def decode_blobs(text: str) -> list[tuple[str, str, str]]:
    """Find base64 / hex / percent-encoded blobs that decode to readable text."""
    out: list[tuple[str, str, str]] = []
    for m in _B64_RE.finditer(text):
        blob = m.group(0)
        if len(out) >= _MAX_BLOBS:
            break
        if blob.isalpha() or blob.isdigit():
            continue  # plain words / numbers are not blobs
        padded = blob + "=" * (-len(blob) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder(padded)
            except (binascii.Error, ValueError):
                continue
            s = _try_text(raw)
            if s is not None:
                out.append((blob, s, "base64"))
                break
    for m in _HEX_RE.finditer(text):
        if len(out) >= _MAX_BLOBS:
            break
        s = _try_text(bytes.fromhex(m.group(0)))
        if s is not None:
            out.append((m.group(0), s, "hex"))
    for m in _PCT_RE.finditer(text):
        if len(out) >= _MAX_BLOBS:
            break
        s = unquote(m.group(0))
        if s != m.group(0) and _printable_ratio(s) > 0.9:
            out.append((m.group(0), s, "percent"))
    return out


def fold(text: str) -> tuple[str, dict[str, int], str, int]:
    """NFKC + remove invisible/bidi chars + decode tags + fold homoglyphs.

    Returns (folded text, hidden-char counts, tag-decoded text, homoglyph count).
    """
    if text.isascii():
        # Fast path (the common case): ASCII has no invisible, bidi or tag
        # characters, NFKC leaves it unchanged and there are no homoglyphs.
        return text, {}, "", 0
    hidden: dict[str, int] = {}
    tags: list[str] = []
    kept: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp in TAG_RANGE:
            if 0xE0020 <= cp <= 0xE007E:
                tags.append(chr(cp - 0xE0000))
            hidden["TAG"] = hidden.get("TAG", 0) + 1
            continue
        if cp in INVISIBLE or cp in BIDI_CONTROLS:
            name = unicodedata.name(ch, f"U+{cp:04X}")
            hidden[name] = hidden.get(name, 0) + 1
            continue
        kept.append(ch)
    s = unicodedata.normalize("NFKC", "".join(kept))
    folded = s.translate(_CONFUSABLE_TABLE)
    homoglyphs = sum(1 for a, b in zip(s, folded, strict=True) if a != b)
    return folded, hidden, "".join(tags), homoglyphs


def normalize(text: str, *, depth: int = 0) -> Normalized:
    text = text[:MAX_SCAN_CHARS]
    # terminal escape codes hide text on screen; rules read the text without them
    folded, hidden, tag_text, homoglyphs = fold(strip_escapes(text))
    n = Normalized(original=text, hidden=hidden, tag_text=tag_text, homoglyphs=homoglyphs)
    n.views.append(View(folded, "homoglyph" if homoglyphs else "plain"))
    if tag_text:
        n.views.append(View(fold(tag_text)[0], "unicode-tags"))
    if depth < _MAX_DECODE_DEPTH:
        for blob, decoded, enc in decode_blobs(folded):
            n.decoded.append((blob, decoded, enc))
            inner = normalize(decoded, depth=depth + 1)
            for v in inner.views:
                n.views.append(View(v.text, enc if v.via == "plain" else f"{enc}+{v.via}"))
            for k, c in inner.hidden.items():
                n.hidden[k] = n.hidden.get(k, 0) + c
    return n
