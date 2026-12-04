"""Readable quotes of hidden content for reports.

A quote shows exactly what was hidden, safely:

* only printable ASCII, newline and tab are kept as they are; every other byte
  becomes a visible middle dot (U+00B7), so a quote can never carry invisible
  or control characters into a report;
* line breaks are kept (CRLF/CR become LF), so code stays readable;
* mostly-binary data (archives, programs) is summarised, not dumped;
* length is bounded by ``MAX_QUOTE_CHARS``; ``more`` counts what was cut.
"""

from __future__ import annotations

from dataclasses import dataclass

#: Most characters one quote may show (user choice: 4,000).
MAX_QUOTE_CHARS = 4000
#: A text region must be at least this share of readable bytes.
_TEXT_RATIO = 0.75
#: This many unreadable bytes in a row end a text block (binary data starts).
_BINARY_RUN = 8
#: How far back a block may extend from a match to find the start of its text.
_MAX_BACK = 2000

_DOT = "\u00b7"


@dataclass(frozen=True)
class Quote:
    kind: str  # "text" | "binary"
    text: str  # empty for binary
    more: int  # characters not shown (text) — 0 when complete
    size: int  # bytes in the quoted area


def _readable(b: int) -> bool:
    return 32 <= b < 127 or b in (9, 10, 13)


def _render(raw: bytes) -> str:
    text = "".join(chr(b) if _readable(b) else _DOT for b in raw)
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _cut(text: str) -> tuple[str, int]:
    if len(text) <= MAX_QUOTE_CHARS:
        return text, 0
    return text[:MAX_QUOTE_CHARS], len(text) - MAX_QUOTE_CHARS


def quote_region(raw: bytes) -> Quote:
    """Quote a whole hidden area (e.g. the bytes after the end of an image)."""
    if not raw:
        return Quote("text", "", 0, 0)
    sample = raw[: MAX_QUOTE_CHARS * 2]
    if sum(_readable(b) for b in sample) / len(sample) < _TEXT_RATIO:
        return Quote("binary", "", 0, len(raw))
    head = raw[: MAX_QUOTE_CHARS * 2]
    text, more = _cut(_render(head).strip())
    more += max(0, len(raw) - len(head))
    return Quote("text", text, more, len(raw))


def quote_block(data: bytes, offset: int, *, backwards: bool = False) -> Quote:
    """Quote the text block that contains ``offset`` (e.g. code at a match).

    The block runs forward until ``_BINARY_RUN`` unreadable bytes in a row, the
    end of the data, or the length limit (short runs of odd bytes inside code
    are kept, as dots). With ``backwards`` it also extends back, up to
    ``_MAX_BACK`` bytes, over readable bytes only: the first unreadable byte
    marks where the text starts, so image data before it is never quoted.
    """
    if not 0 <= offset < len(data):
        return Quote("text", "", 0, 0)
    start = offset
    if backwards:
        floor = max(0, offset - _MAX_BACK)
        while start > floor and _readable(data[start - 1]):
            start -= 1
    end, run, limit = start, 0, min(len(data), start + MAX_QUOTE_CHARS * 2)
    while end < limit:
        run = 0 if _readable(data[end]) else run + 1
        if run >= _BINARY_RUN:
            end -= run - 1
            break
        end += 1
    raw = data[start:end]
    text, more = _cut(_render(raw).strip(" \n\t" + _DOT))
    return Quote("text", text, more, len(raw))
