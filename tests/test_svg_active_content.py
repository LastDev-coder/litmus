from __future__ import annotations

from pathlib import Path

import pytest

from litmus.artifact import load_bytes
from litmus.image_structure import scan_svg
from litmus.model import Finding, Report, Severity
from litmus.pipeline import TransformOptions, analyze, inspect
from litmus.transform.file_strip import strip_svg_active_content
from litmus.validate.svg import validate_svg_strip

NS = 'xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"'
CLEAN_SVG = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    "<!-- drawn by hand -->\n"
    f'<svg {NS} viewBox="0 0 10 10">\n'
    '  <defs><linearGradient id="g"><stop offset="0"/></linearGradient></defs>\n'
    '  <rect width="10" height="10" fill="url(#g)"/>\n'
    '  <use xlink:href="#g"/>\n'
    '  <a href="#top"><text x="1" y="5">Hello, world</text></a>\n'
    "</svg>\n"
)


def build_svg(body: str, *, prolog: str = "") -> str:
    return f'{prolog}<svg {NS} viewBox="0 0 10 10">{body}<rect width="1" height="1"/></svg>'


def _threats(svg: str | bytes, name: str = "x.svg") -> list[Finding]:
    data = svg.encode() if isinstance(svg, str) else svg
    report = inspect(load_bytes(data, path=Path(name)))
    return [f for f in report.findings if f.detector == "image_threats"]


def _one(findings: list[Finding], category: str) -> Finding:
    hits = [f for f in findings if f.category == category]
    assert len(hits) == 1, [f.category for f in findings]
    return hits[0]


def _clean(svg: str) -> tuple[Report, bytes]:
    return analyze(load_bytes(svg.encode(), path=Path("x.svg")), options=TransformOptions())


# --- detection ------------------------------------------------------------------


def test_clean_svg_has_no_threat_findings() -> None:
    assert _threats(CLEAN_SVG) == []


def test_script_element_is_flagged_and_removable() -> None:
    active = _one(_threats(build_svg("<script>alert(1)</script>")), "svg_active_content")
    assert active.severity is Severity.WARNING
    assert active.details["kinds"] == {"script_element": 1}
    assert active.removable_by == ["strip_svg_active_content"]


@pytest.mark.parametrize(
    ("body", "kind"),
    [
        ('<g onload="alert(1)"/>', "event_handler_attribute"),
        ("<g ONCLICK='x()'/>", "event_handler_attribute"),
        ('<a href="javascript:alert(1)"><text>t</text></a>', "javascript_url"),
        ('<a xlink:href="jav&#x61;script:alert(1)"><text>t</text></a>', "javascript_url"),
        ('<a href=" java&#x09;script&#58;alert(1)"><text>t</text></a>', "javascript_url"),
        ('<a href="data:text/html;base64,PHNjcmlwdD4="><text>t</text></a>', "data_html_url"),
    ],
)
def test_active_attributes_are_flagged(body: str, kind: str) -> None:
    active = _one(_threats(build_svg(body)), "svg_active_content")
    assert active.details["kinds"] == {kind: 1}
    assert active.removable_by == ["strip_svg_active_content"]


def test_foreign_object_is_a_separate_notice() -> None:
    # Diagram tools (Mermaid, draw.io) use foreignObject for labels: a NOTICE,
    # reported apart from script-capable content.
    svg = build_svg(
        '<foreignObject><div xmlns="http://www.w3.org/1999/xhtml">x</div></foreignObject>'
        '<g onload="x()"/>'
    )
    findings = _threats(svg)
    active = _one(findings, "svg_active_content")
    assert active.details["kinds"] == {"event_handler_attribute": 1}
    assert active.removable_by == ["strip_svg_active_content"]
    foreign = _one(findings, "svg_foreign_object")
    assert foreign.severity is Severity.NOTICE
    assert foreign.details["count"] == 1


def test_mermaid_style_foreign_object_alone_is_only_a_notice() -> None:
    svg = build_svg(
        '<foreignObject width="9" height="9"><div xmlns="http://www.w3.org/1999/xhtml">'
        '<span class="nodeLabel">Start</span></div></foreignObject>'
    )
    findings = _threats(svg)
    assert [f.category for f in findings] == ["svg_foreign_object"]
    assert all(f.severity is not Severity.WARNING for f in findings)


def test_iframe_embed_object_are_flagged() -> None:
    kinds = scan_svg(build_svg("<iframe/><embed/><object/>")).active
    assert kinds == {"iframe": 1, "embed": 1, "object": 1}


def test_external_references_are_a_notice() -> None:
    svg = build_svg(
        '<image href="https://tracker.example/p.png"/>'
        '<use xlink:href="//cdn.example/s.svg#a"/>'
        "<style>@import url(http://x.example/a.css); rect{fill:url( 'https://y.example/f')}</style>"
    )
    ref = _one(_threats(svg), "svg_external_reference")
    assert ref.severity is Severity.NOTICE
    assert ref.details["count"] == 4
    # Namespace declarations and local fragment references are not references.
    assert scan_svg(CLEAN_SVG).external_references == 0


def test_doctype_entities_are_flagged() -> None:
    svg = build_svg(
        "<text>&x;</text>", prolog='<!DOCTYPE svg [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
    )
    entities = _one(_threats(svg), "svg_xml_entities")
    assert entities.severity is Severity.WARNING
    assert entities.removable_by == []


def test_svg_extension_on_php_is_a_warning() -> None:
    mismatch = _one(_threats("<?php echo 1; ?>"), "type_mismatch")
    assert mismatch.severity is Severity.WARNING
    assert mismatch.details == {"declared": "svg", "detected": "php"}


def test_svg_root_after_bom_declaration_comments_and_doctype() -> None:
    prolog = (
        '\ufeff<?xml version="1.0"?>\n<!-- a -->\n'
        '<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">\n'
    )
    assert _threats(build_svg("", prolog=prolog)) == []


# --- cleaning -------------------------------------------------------------------


def test_script_handlers_and_urls_are_removed_with_tree_proof() -> None:
    svg = build_svg(
        "<metadata><rdf:RDF xmlns:rdf='http://www.w3.org/1999/02/22-rdf-syntax-ns#'/></metadata>"
        '<script type="text/javascript"><![CDATA[alert("</g>")]]></script>'
        '<g onload="alert(1)" fill="red"><circle r="1"/></g>'
        '<a href="jav&#x61;script:alert(1)"><text>Hi <script>x()</script>there</text></a>'
    )
    report, out = _clean(svg)
    text = out.decode()
    assert report.transformation.accepted is True
    assert "script" not in text.lower() and "onload" not in text and "<metadata" not in text
    assert '<g fill="red"><circle r="1"/></g>' in text
    ops = {op.operation: op for op in report.transformation.operations}
    assert ops["strip_svg_metadata"].applied is True
    active = ops["strip_svg_active_content"]
    assert active.details["removed"] == {
        "script_element": 2,
        "event_handler_attribute": 1,
        "javascript_url": 1,
    }
    assert active.changes > 0
    checks = {c.name: c.passed for c in report.validation.checks}
    assert checks == {"svg_parses_after": True, "svg_visible_tree_preserved": True}
    # The cleaned file no longer carries anything the inspector flags as active.
    assert not any(f.category == "svg_active_content" for f in _threats(text))


def test_self_closing_script_does_not_swallow_following_content() -> None:
    svg = build_svg('<script href="a.js"/><circle r="2"/><script>y()</script>')
    out, counts = strip_svg_active_content(svg)
    assert '<circle r="2"/>' in out
    assert counts == {"script_element": 2}


def test_foreign_object_and_external_refs_are_kept() -> None:
    svg = build_svg(
        '<foreignObject><div xmlns="http://www.w3.org/1999/xhtml">x</div></foreignObject>'
        '<image href="https://example.com/a.png"/>'
    )
    report, out = _clean(svg)
    assert report.transformation.accepted is True
    assert out == svg.encode()


def test_entity_svg_is_refused_without_parsing() -> None:
    svg = build_svg(
        "<text>&a;</text>",
        prolog='<!DOCTYPE svg [<!ENTITY a "aaaaaaaa"><!ENTITY b "&a;&a;&a;">]>',
    )
    report, out = _clean(svg)
    assert report.transformation.accepted is False
    assert report.transformation.rejected_reason == (
        "SVG declares XML entities; litmus does not parse or rewrite it, so nothing was changed"
    )
    assert out == svg.encode()
    assert report.validation.performed is False


def test_unclosed_script_is_refused() -> None:
    report, out = _clean(build_svg("<script>alert(1)"))
    assert report.transformation.accepted is False
    assert out == build_svg("<script>alert(1)").encode()


def test_unparseable_original_is_refused_as_unprovable() -> None:
    svg = build_svg("<text>a&nbsp;b</text><metadata>x</metadata>")
    report, _ = _clean(svg)
    assert report.transformation.accepted is False
    tree = next(c for c in report.validation.checks if c.name == "svg_visible_tree_preserved")
    assert tree.passed is None
    assert tree.detail == "Original does not parse as XML; preservation is unprovable."
    assert "svg_visible_tree_preserved" in (report.transformation.rejected_reason or "")
    assert report.transformation.rejected_reason.startswith("svg validation failed: ")  # type: ignore[union-attr]


def test_changed_drawing_element_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    def tamper(text: str) -> tuple[str, dict[str, int]]:
        return text.replace('width="1"', 'width="2"'), {}

    monkeypatch.setattr("litmus.pipeline.strip_svg_active_content", tamper)
    svg = build_svg("<metadata>x</metadata>")
    report, out = _clean(svg)
    assert report.transformation.accepted is False
    assert report.transformation.rejected_reason == (
        "svg validation failed: svg_visible_tree_preserved"
    )
    assert out == svg.encode()


@pytest.mark.parametrize(
    ("before", "after", "expected"),
    [
        ("<svg><rect/></svg>", "<svg><rect/></svg>", True),
        ("<svg><rect/>text</svg>", "<svg><rect/> text </svg>", True),  # whitespace only
        ("<svg><rect/></svg>", "<svg><circle/></svg>", False),
        ("<svg><text>a</text></svg>", "<svg><text>b</text></svg>", False),
        ('<svg><rect a="1"/></svg>', '<svg><rect a="2"/></svg>', False),
        ("<svg><rect/></svg>", "<svg><rect/><rect/></svg>", False),
        ("<svg><rect/></svg>", "<svg><rect>", False),
    ],
)
def test_tree_proof(before: str, after: str, expected: bool) -> None:
    report = validate_svg_strip(before, after)
    assert report.all_passed is expected


def test_svg_clean_is_deterministic() -> None:
    svg = build_svg('<script>a()</script><g onclick="b()"/><metadata>m</metadata>')
    assert _clean(svg)[1] == _clean(svg)[1]


def test_bom_is_preserved() -> None:
    svg = "\ufeff" + build_svg('<g onload="x()"/>')
    report, out = _clean(svg)
    assert report.transformation.accepted is True
    assert out.startswith("\ufeff".encode())


# --- proof soundness (review 1a) ------------------------------------------------

XHTML = 'xmlns="http://www.w3.org/1999/xhtml"'


@pytest.mark.parametrize(
    "body",
    [
        # (i) "metadata" inside XHTML is ordinary rendered text, not SVG metadata.
        f"<foreignObject><div {XHTML}>Pay <metadata>$1,000,000</metadata> now</div>"
        "</foreignObject>",
        # (ii) XML is case-sensitive: <Script> is an unknown, rendered element.
        f"<foreignObject><div {XHTML}><Script>Visible</Script></div></foreignObject>",
        # (iii) javascript: only matters on href; a form value is content.
        f'<foreignObject><input {XHTML} value="javascript: is fun"/></foreignObject>',
        # (iv) "onion" is not an event handler; CSS can select on it.
        '<style>rect[onion]{fill:red}</style><rect onion="1" width="2"/>',
    ],
)
def test_clean_never_drops_visible_content(body: str) -> None:
    svg = build_svg(body)
    report, out = _clean(svg)
    assert out == svg.encode(), report.transformation.rejected_reason


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (
            f"<svg><foreignObject><div {XHTML}>Pay <metadata>$1</metadata> now</div>"
            "</foreignObject></svg>",
            f"<svg><foreignObject><div {XHTML}>Pay  now</div></foreignObject></svg>",
        ),
        (
            f"<svg><foreignObject><div {XHTML}><Script>Visible</Script></div>"
            "</foreignObject></svg>",
            f"<svg><foreignObject><div {XHTML}></div></foreignObject></svg>",
        ),
        ('<svg><input value="javascript: is fun"/></svg>', "<svg><input/></svg>"),
        ('<svg><rect onion="1"/></svg>', "<svg><rect/></svg>"),
        ("<svg><SCRIPT>x</SCRIPT><rect/></svg>", "<svg><rect/></svg>"),
    ],
)
def test_proof_rejects_removal_outside_the_strip_rules(before: str, after: str) -> None:
    assert validate_svg_strip(before, after).all_passed is False


def test_metadata_in_a_foreign_namespace_makes_the_clean_refuse() -> None:
    svg = build_svg(
        f"<metadata>m</metadata><foreignObject><div {XHTML}>Pay <metadata>$1</metadata>"
        " now</div></foreignObject>"
    )
    report, out = _clean(svg)
    assert report.transformation.accepted is False
    assert report.transformation.rejected_reason == (
        "svg validation failed: svg_visible_tree_preserved"
    )
    assert out == svg.encode()


def test_xhtml_script_inside_foreign_object_is_removed() -> None:
    svg = build_svg(f"<foreignObject><div {XHTML}>a<script>steal()</script>b</div></foreignObject>")
    report, out = _clean(svg)
    assert report.transformation.accepted is True
    assert b"steal" not in out and b">ab</div>" in out


def test_real_event_handlers_are_matched_from_a_closed_list() -> None:
    svg = build_svg('<rect onclick="a()" onmouseover="b()" onbegin="c()" onion="1"/>')
    out, counts = strip_svg_active_content(svg)
    assert counts == {"event_handler_attribute": 3}
    assert 'onion="1"' in out


# --- performance on hostile input (review 2a, 2b) ---------------------------------


@pytest.mark.parametrize(
    "hostile",
    [
        "<" + "a" * 200_000,
        "<svg><a" + " " * 200_000,
        "<svg><a b=" + "c" * 200_000,
        "<svg>" + "url(" + " " * 200_000,
        "<svg>" + "<metadata" * 40_000,
        "<svg>" + "<?xpacket " * 40_000,
        "<svg>" + "<script" * 40_000,
        "<!DOCTYPE x>" * 200_000,
        "<!DOCTYPE x [" + "<!-- -->" * 50_000,
    ],
)
def test_hostile_svg_is_handled_in_linear_time(hostile: str) -> None:
    import time

    from litmus.inspectors import ImageThreatInspector
    from litmus.pipeline import transform

    # Times this module's code paths (threat scan, SVG clean and proof) only;
    # the other inspectors have their own performance characteristics.
    artifact = load_bytes(hostile.encode(), path=Path("x.svg"))
    start = time.perf_counter()
    ImageThreatInspector().inspect(artifact)
    transform(artifact, TransformOptions())
    assert time.perf_counter() - start < 1.0


# --- XML entities (review 3a) -----------------------------------------------------


def test_illustrator_style_simple_entities_are_a_notice_and_still_refused() -> None:
    prolog = (
        '<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" '
        '"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd" ['
        '<!ENTITY ns_svg "http://www.w3.org/2000/svg">'
        "<!ENTITY ns_xlink 'http://www.w3.org/1999/xlink'>]>"
    )
    svg = build_svg("", prolog=prolog)
    entities = _one(_threats(svg), "svg_xml_entities")
    assert entities.severity is Severity.NOTICE
    assert entities.details["risk"] == "simple_text_entities"
    assert "will not parse or clean" in entities.summary
    report, out = _clean(svg)
    assert report.transformation.accepted is False and out == svg.encode()


@pytest.mark.parametrize(
    "decl",
    [
        '<!ENTITY a SYSTEM "file:///etc/passwd">',
        '<!ENTITY a PUBLIC "x" "http://e.example/a">',
        '<!ENTITY % p "x">',
        '<!ENTITY a "&b;&b;">',
        '<!ENTITY a "<rect/>">',
        '<!ENTITY a "50%">',
    ],
)
def test_risky_entities_stay_a_warning(decl: str) -> None:
    svg = build_svg("", prolog=f"<!DOCTYPE svg [{decl}]>")
    entities = _one(_threats(svg), "svg_xml_entities")
    assert entities.severity is Severity.WARNING
    assert entities.details["risk"] == "expansion_or_external"
