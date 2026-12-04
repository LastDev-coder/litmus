"""Validation for SVG cleaning: the visible element tree must be unchanged.

Both documents are parsed and reduced to a canonical tree: element tags,
attributes and whitespace-normalised text. Only what the SVG clean is allowed
to remove is left out, by the definitions shared with the strip in
``image_structure``: ``script``/``metadata`` in the SVG namespace (or none),
``script`` in XHTML, ``xmpmeta`` in the XMP namespace (all case-sensitive),
processing instructions such as ``xpacket``, a closed list of event-handler
attributes, and ``javascript:`` / ``data:text/html`` values of ``href`` /
``xlink:href``. The tail text of a left-out element is merged into the
surrounding text. Any other difference, however small, fails the proof, so a
strip that removes anything outside these rules is rejected.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from ..image_structure import (
    active_attribute_kind,
    svg_declares_entities,
    svg_strip_removes_element,
)
from ..model import Check, ValidationReport

_Node = tuple[str, tuple[tuple[str, str], ...], tuple[object, ...]]


def _parse(text: str) -> tuple[ET.Element | None, str | None]:
    try:
        return ET.fromstring(text.removeprefix("\ufeff")), None
    except ET.ParseError as exc:
        return None, str(exc)


def _excluded(elem: ET.Element) -> bool:
    return isinstance(elem.tag, str) and svg_strip_removes_element(elem.tag)


def _ws(text: str) -> str:
    return " ".join(text.split())


def _canon(elem: ET.Element) -> _Node:
    content: list[object] = []
    buffer = elem.text or ""
    for child in elem:
        if _excluded(child):
            buffer += child.tail or ""
            continue
        if _ws(buffer):
            content.append(_ws(buffer))
        content.append(_canon(child))
        buffer = child.tail or ""
    if _ws(buffer):
        content.append(_ws(buffer))
    attrs = tuple(
        sorted(
            (k, v) for k, v in elem.attrib.items() if active_attribute_kind(k, v, raw=False) is None
        )
    )
    return (str(elem.tag), attrs, tuple(content))


def _report(checks: list[Check]) -> ValidationReport:
    results = [c.passed for c in checks]
    if False in results:
        all_passed: bool | None = False
    elif None in results:
        all_passed = None
    else:
        all_passed = True
    return ValidationReport(performed=True, all_passed=all_passed, checks=checks)


def validate_svg_strip(before: str, after: str) -> ValidationReport:
    if svg_declares_entities(before) or svg_declares_entities(after):
        # Never hand an entity-declaring document to an XML parser.
        detail = "SVG declares XML entities; it was not parsed, so nothing can be proven."
        return _report(
            [
                Check(name="svg_parses_after", passed=None, detail=detail),
                Check(name="svg_visible_tree_preserved", passed=None, detail=detail),
            ]
        )

    after_root, after_error = _parse(after)
    checks = [
        Check(
            name="svg_parses_after",
            passed=after_root is not None,
            detail="Output still parses as XML."
            if after_root is not None
            else f"Output no longer parses as XML: {after_error}",
        )
    ]

    before_root, _ = _parse(before)
    if before_root is None:
        checks.append(
            Check(
                name="svg_visible_tree_preserved",
                passed=None,
                detail="Original does not parse as XML; preservation is unprovable.",
            )
        )
        return _report(checks)
    if after_root is None:
        checks.append(
            Check(
                name="svg_visible_tree_preserved",
                passed=False,
                detail="Output does not parse, so its element tree differs from the original.",
            )
        )
        return _report(checks)

    try:
        same = _canon(before_root) == _canon(after_root)
    except RecursionError:
        checks.append(
            Check(
                name="svg_visible_tree_preserved",
                passed=None,
                detail="SVG is nested too deeply to compare; preservation is unprovable.",
            )
        )
        return _report(checks)
    checks.append(
        Check(
            name="svg_visible_tree_preserved",
            passed=same,
            detail=(
                "Element tree, attributes and text are unchanged apart from removed "
                "metadata and active content."
                if same
                else "The element tree changed beyond metadata and active content."
            ),
        )
    )
    return _report(checks)
