"""Static and node-backed checks of the self-contained web UI page.

The page is one HTML/CSS/JS string. These tests pin the properties that keep
it safe to render untrusted file names, summaries and engine strings: a
complete ``esc()``, no unescaped attribute interpolation, no external
resources, and plain-language labels for every finding category.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from litmus import pipeline
from litmus.server import _Handler
from litmus.web_ui import INDEX_HTML

EXPECTED_CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src data:; connect-src 'self'; form-action 'none'"
)

#: The only URL allowed in the page: the SVG XML namespace inside the inline
#: data-URL favicon (the litmus strip mark). It is an identifier, never fetched.
_ALLOWED_URLS = {"http://www.w3.org/2000/svg"}

CATEGORIES = [
    # text / unicode
    "zero_width",
    "unicode_tag_char",
    "bidi_control",
    "exotic_space",
    "other_invisible",
    "variation_selector",
    "control_char",
    "byte_order_mark",
    "mixed_script_word",
    "unicode_normalization",
    "mixed_line_endings",
    "markup_comment",
    # provenance + metadata
    "c2pa_manifest",
    "pdf_info_dictionary",
    "pdf_xmp_metadata",
    "photo_location",
    "photo_exif",
    "office_metadata",
    "png_metadata",
    "jpeg_metadata",
    "svg_metadata",
    "webp_metadata",
    "gif_metadata",
    "tiff_metadata",
    # image threats
    "trailing_data",
    "embedded_file_signature",
    "type_mismatch",
    "decompression_bomb_risk",
    "malformed_container",
    "corrupt_chunk",
    "scan_limited",
    "svg_active_content",
    "svg_foreign_object",
    "svg_external_reference",
    "svg_xml_entities",
    "signature_match",
]

#: Distinctive substring of each refusal -> the full message the UI receives.
_IMAGE_REFUSALS = {
    "EXIF orientation tag rotates or flips": (
        "the photo's EXIF orientation tag rotates or flips it on screen; removing the tag "
        "would change how it displays, so nothing was changed"
    ),
    "stores additional images after its end marker": (
        "JPEG stores additional images after its end marker (multi-picture / HDR gain "
        "map / motion photo); removing them would change what some displays show, so "
        "nothing was changed"
    ),
    "SVG declares XML entities": (
        "SVG declares XML entities; litmus does not parse or rewrite it, so nothing was changed"
    ),
}
_CODE_REFUSALS = {
    "and neither does the cleaned version": pipeline.CODE_ORIGINAL_BROKEN_REJECTION,
    "does not parse, so litmus cannot prove": pipeline.CODE_ORIGINAL_UNPARSEABLE_REFUSAL,
    "but a text check failed": (
        "validation failed: lexical_similarity. " + pipeline.CODE_TEXT_CHECK_REFUSAL
    ),
}
_FALLBACK_START = "The result couldn't be verified"

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not on PATH")


def _js_block(start: str) -> str:
    """Return the JS source starting with ``start``: one balanced line, or up to ``}``/``};``."""
    lines = INDEX_HTML.splitlines()
    for i, line in enumerate(lines):
        if not line.startswith(start):
            continue
        if line.count("{") == line.count("}") and line.rstrip().endswith(("}", ";")):
            return line
        for j in range(i + 1, len(lines)):
            if lines[j] in ("}", "};"):
                return "\n".join(lines[i : j + 1])
    raise AssertionError(f"JS block not found: {start!r}")


def _run_node(sources: list[str], body: str, payload: object) -> object:
    code = (
        "\n".join(sources)
        + '\nconst inp=JSON.parse(require("fs").readFileSync(0,"utf8"));\n'
        + body
    )
    proc = subprocess.run(
        ["node", "-e", code],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return json.loads(proc.stdout)


# --- (a) no external resources; CSP unchanged ------------------------------


def test_template_has_no_external_urls() -> None:
    urls = set(re.findall(r"https?://[^\s\"'<>)%]+", INDEX_HTML))
    assert urls <= _ALLOWED_URLS, urls - _ALLOWED_URLS
    # no protocol-relative or CSS-imported resources either
    assert not re.search(r"""(?:src|href)=["']//""", INDEX_HTML)
    assert "@import" not in INDEX_HTML


def test_csp_header_is_unchanged() -> None:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:  # noqa: S310 - loopback only
            assert resp.headers["Content-Security-Policy"] == EXPECTED_CSP
            assert resp.headers["X-Content-Type-Options"] == "nosniff"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


# --- (b) esc() escapes every HTML-significant character --------------------


@needs_node
def test_esc_escapes_all_html_significant_characters() -> None:
    inputs = ['"><img src=x onerror=alert(1)>', "'", "`", "&", "a<b>c", 'x" onmouseover="y']
    escaped = _run_node(
        [_js_block("function esc(")],
        "process.stdout.write(JSON.stringify(inp.map(esc)));",
        inputs,
    )
    assert isinstance(escaped, list)
    for out in escaped:
        assert not re.search(r"[<>\"'`]", out), out
        # every & starts a known entity
        assert re.fullmatch(r"(?:[^&]|&(?:amp|lt|gt|quot|#39|#96);)*", out), out
    assert escaped[0] == "&quot;&gt;&lt;img src=x onerror=alert(1)&gt;"
    assert escaped[1] == "&#39;"
    assert escaped[2] == "&#96;"
    assert escaped[3] == "&amp;"


# --- (c) no attribute interpolation without esc() ---------------------------

#: Attribute interpolations whose value is never derived from file content.
_TRUSTED_ATTR_EXPRESSIONS = {"kind", "dot", "k.cls", "k.role", "80+i*60", "i*40"}


def test_no_unescaped_attribute_interpolation() -> None:
    script = INDEX_HTML.split("<script>", 1)[1]
    bad = []
    for match in re.finditer(r"([\w-]+)=\"([^\"]*)\"", script):
        attr, value = match.groups()
        for expr in re.findall(r"\$\{([^}]*)\}", value):
            if expr.startswith("esc("):
                continue
            sensitive = attr in ("download", "title", "href", "src") or attr.startswith("data-")
            if sensitive or expr not in _TRUSTED_ATTR_EXPRESSIONS:
                bad.append(f'{attr}="{value}"')
    assert not bad, bad
    # downloads are wired via DOM properties, never a data URL built in HTML
    assert not re.search(r"<a\b[^>]*\shref=", script)


# --- (d) plain-language labels for every category ---------------------------


def test_every_category_has_a_plain_language_label() -> None:
    block = _js_block("const CATS={")
    keys = set(re.findall(r"^\s*([a-z0-9_]+):\{", block, flags=re.MULTILINE))
    missing = [c for c in CATEGORIES if c not in keys]
    assert not missing, missing


@needs_node
def test_unknown_category_falls_back_to_escaped_raw_name() -> None:
    sources = [_js_block("function esc("), _js_block("function own("), _js_block("const CATS={")]
    sources.append(_js_block("function catTitle("))
    titles = _run_node(
        sources,
        "process.stdout.write(JSON.stringify(inp.map(catTitle)));",
        ["brand_new_thing", "x_<img src=x>", "constructor", "trailing_data"],
    )
    assert titles == [
        "brand new thing",
        "x &lt;img src=x&gt;",
        "constructor",
        "Extra data after the image",
    ]


# --- (e) friendlyReason covers each refusal --------------------------------


def test_refusal_substrings_match_pipeline_messages() -> None:
    source = Path(pipeline.__file__).read_text(encoding="utf-8")
    for needle, message in {**_IMAGE_REFUSALS, **_CODE_REFUSALS}.items():
        assert needle in message
    for needle in _IMAGE_REFUSALS:
        assert needle in source


def test_friendly_reason_mentions_each_refusal() -> None:
    block = _js_block("function friendlyReason(")
    for needle in {**_IMAGE_REFUSALS, **_CODE_REFUSALS}:
        assert needle in block, needle


@needs_node
def test_friendly_reason_gives_specific_text_for_each_refusal() -> None:
    messages = list({**_IMAGE_REFUSALS, **_CODE_REFUSALS}.values())
    texts = _run_node(
        [_js_block("function friendlyReason(")],
        "process.stdout.write(JSON.stringify(inp.map(friendlyReason)));",
        messages,
    )
    assert isinstance(texts, list)
    assert len(set(texts)) == len(texts)  # each refusal gets its own wording
    for text in texts:
        assert not text.startswith(_FALLBACK_START), text


# --- threat verdict banner ------------------------------------------------


def _banner_sources() -> list[str]:
    return [
        _js_block("function esc("),
        _js_block("function own("),
        _js_block("const CATS={"),
        _js_block("function catTitle("),
        _js_block("const SCOPE_NOTE="),
        _js_block("const THREAT={"),
        _js_block("function engineList("),
        _js_block("function threatBanner("),
    ]


@needs_node
def test_threat_banner_wording_roles_and_escaping() -> None:
    evil = '"><img src=x onerror=alert(1)>'
    note = "No threat indicators found is not proof that a file is safe."
    cases = [
        {
            "threat_level": "high",
            "reasons": [{"category": "embedded_file_signature", "summary": evil}],
            "engines": ["structural", "yara (<script>x</script>)"],
            "note": note,
        },
        {
            "threat_level": "suspicious",
            "reasons": [{"category": "corrupt_chunk", "summary": "PNG has 1 chunk"}],
            "engines": ["structural"],
            "note": note,
        },
        {"threat_level": "none_found", "reasons": [], "engines": ["structural"], "note": note},
        None,
    ]
    high, sus, none, missing = _run_node(
        _banner_sources(),
        "process.stdout.write(JSON.stringify(inp.map(threatBanner)));",
        cases,
    )
    assert 'role="alert"' in high and "Possible threat found" in high
    assert "Another file hidden inside" in high
    assert "<img" not in high and "<script" not in high
    assert "Checked by: structural checks, yara (&lt;script&gt;" in high
    assert 'role="status"' in sus and "Something unusual found" in sus
    assert 'role="status"' in none and "No threat indicators found" in none
    assert note in none
    for banner in (high, sus, none):
        assert "not an antivirus" in banner
        lowered = banner.lower()
        assert "virus-free" not in lowered and "malware-free" not in lowered
        assert "malware detected" not in lowered
    # "safe" only ever appears inside the "not proof ... safe" note
    assert "safe" not in none.replace(note, "").lower()
    assert missing == ""  # an old report without `security` gets no banner


def test_drop_zone_hint_lists_supported_types() -> None:
    for kind in ("gif", "webp", "bmp", "ico", "tiff", "heic/avif", "pdf", "docx / xlsx / pptx"):
        assert kind in INDEX_HTML
    assert "(inspection; cleaning where supported)" in INDEX_HTML


# --- Export report (PDF) button ----------------------------------------------------


def test_export_button_is_on_every_result_screen() -> None:
    row = _js_block("const RESET_ROW=")
    assert 'id="exportbtn"' in row
    assert "Export report (PDF)" in row
    assert 'id="exportmsg"' in row


def test_export_opens_window_before_fetch_and_resets_with_results() -> None:
    fn = _js_block("async function exportReport(")
    assert fn.index("window.open(") < fn.index('fetch("/api/security-report"')
    assert "REPORTS=[]" in _js_block("function resetAll(")
    assert "exportReport" in _js_block("function wireResults(")


@needs_node
def test_export_writes_report_and_prints() -> None:
    sources = [
        "let REPORTS=[];const msgs=[];const $=()=>({set textContent(v){msgs.push(v);}});",
        _js_block("const EXPORT_BLOCKED="),
        _js_block("async function exportReport("),
    ]
    body = """
(async()=>{
  const results={};
  // 1) normal run
  let writes=[],printed=0,closed=0,posted=null;
  global.window={open:()=>({document:{open(){},write:s=>writes.push(s),close(){}},
                 focus(){},print(){printed++;},close(){closed++;}}),
                 setTimeout:(f)=>f()};
  global.setTimeout=(f)=>f();
  global.fetch=async(url,opts)=>{posted={url,body:JSON.parse(opts.body)};
    return {ok:true,json:async()=>({html:"<p>REPORT</p>"})};};
  REPORTS=[{a:1}];
  await exportReport();
  results.normal={writes,printed,posted};
  // 2) popup blocked
  global.window.open=()=>null;msgs.length=0;
  await exportReport();
  results.blocked=msgs.slice();
  // 3) server error closes the window and explains
  writes=[];closed=0;
  global.window.open=()=>({document:{open(){},write:s=>writes.push(s),close(){}},
                 focus(){},print(){},close(){closed++;}});
  global.fetch=async()=>({ok:false,json:async()=>({error:"bad"})});msgs.length=0;
  await exportReport();
  results.error={closed,msgs:msgs.slice()};
  process.stdout.write(JSON.stringify(results));
})();
"""
    res = _run_node(sources, body, None)
    assert res["normal"]["posted"] == {
        "url": "/api/security-report",
        "body": {"reports": [{"a": 1}]},
    }
    assert "<p>REPORT</p>" in res["normal"]["writes"]
    assert res["normal"]["printed"] == 1
    assert any("pop-ups" in m for m in res["blocked"])
    assert res["error"]["closed"] == 1
    assert any("could not be created" in m for m in res["error"]["msgs"])


def test_in_progress_strip_runs_the_scan_sweep() -> None:
    assert 'readingStrip("idle","in progress","scanning")' in INDEX_HTML
    assert ".strip.scanning .sg-bar{" in INDEX_HTML
    assert "@keyframes scan{" in INDEX_HTML


def test_critical_result_is_marked_more_strongly() -> None:
    assert ".report:has(.sg.crit.on){border-top:3px solid var(--red)}" in INDEX_HTML
    assert "border-left:4px solid var(--red)" in INDEX_HTML
    assert ".chip.critical{color:var(--on-red);background:var(--red)}" in INDEX_HTML
    # --on-red is defined for both the light and the dark palette
    assert INDEX_HTML.count("--on-red:") == 2


def test_reduced_motion_stops_every_animation() -> None:
    block = INDEX_HTML.split("@media (prefers-reduced-motion:reduce){", 1)[1]
    assert "animation:none!important" in block.split("}", 1)[0] + "}"
