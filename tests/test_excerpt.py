"""Readable quotes of hidden content: safe, line-preserving, bounded."""

from __future__ import annotations

from litmus.excerpt import (
    MAX_QUOTE_CHARS,
    Quote,
    quote_block,
    quote_region,
)

PHP = b"<?php\n  echo 'MK';\n  system($_GET['c']);\n?>"


def test_text_region_is_quoted_in_full_with_line_breaks() -> None:
    q = quote_region(b"\n" + PHP + b"\n")
    assert q == Quote(kind="text", text=PHP.decode(), more=0, size=len(PHP) + 2)


def test_non_printable_bytes_become_visible_dots() -> None:
    q = quote_region(b"<?php system(1); \x00\x07?>\xe2\x80\x8b")
    assert q.kind == "text"
    assert q.text == "<?php system(1); \u00b7\u00b7?>\u00b7\u00b7\u00b7"
    # Only printable ASCII, newline, tab and the visible dot can appear.
    assert all(c in "\n\t\u00b7" or 32 <= ord(c) < 127 for c in q.text)


def test_binary_region_is_summarised_not_dumped() -> None:
    q = quote_region(b"PK\x03\x04" + bytes(range(256)) * 4)
    assert q.kind == "binary"
    assert q.text == ""
    assert q.size == 4 + 1024


def test_long_text_is_cut_at_the_limit_and_counts_the_rest() -> None:
    raw = b"A" * (MAX_QUOTE_CHARS + 500)
    q = quote_region(raw)
    assert len(q.text) == MAX_QUOTE_CHARS
    assert q.more == 500


def test_crlf_is_normalised() -> None:
    assert quote_region(b"a\r\nb\rc").text == "a\nb\nc"


def test_block_runs_from_the_marker_until_binary_starts() -> None:
    data = b"\xff\xd8\x00\x01" + PHP + b"\x00" * 8 + b"more text"
    q = quote_block(data, 4)
    assert q.text == PHP.decode()


def test_block_extends_backwards_to_the_start_of_the_text() -> None:
    data = b"\x00" * 10 + b"header line\n" + PHP + b"\x00" * 10
    q = quote_block(data, 10 + len(b"header line\n") + 6, backwards=True)
    assert q.text == "header line\n" + PHP.decode()


def test_block_keeps_short_runs_of_odd_bytes_inside_code() -> None:
    data = b"<?php a(); \x00\x00 b(); ?>" + b"\x00" * 12
    assert quote_block(data, 0).text == "<?php a(); \u00b7\u00b7 b(); ?>"


def test_block_out_of_range_is_empty() -> None:
    assert quote_block(b"abc", 10) == Quote(kind="text", text="", more=0, size=0)


def test_backwards_stops_at_the_first_unreadable_byte() -> None:
    data = b"IDATx\x9ccd\xf8\xff\x00P\x82IEND\xaeB`\x82<?php system($_GET[0]); ?>"
    at = data.index(b"system")
    assert quote_block(data, at, backwards=True).text == "<?php system($_GET[0]); ?>"
