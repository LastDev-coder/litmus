"""Concise, plain-language security report (HTML or Markdown).

Layout, in order:

1. Four metrics: Files checked · Critical · Warning · No issues found.
2. "Files that need attention": one card per unsafe file (critical first) with
   the file name, exactly what was found (with a quote of hidden text where
   there is one), why it is suspicious, and one recommended action.
3. One footer line on what the checks can and cannot tell.

The report re-presents findings the inspectors already made; it detects
nothing by itself. "No issues found" is never presented as "safe".

HTML output is one self-contained page: inline CSS, a CSP that blocks all
scripts, no links, no external resources. Every value from a scanned file is
escaped.
"""

from __future__ import annotations

import html
from collections.abc import Callable, Collection
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import PurePath

from .model import BatchReport, EvidenceClass, Finding, Report, ThreatLevel
from .security import assess, level_of

METRIC_LABELS = ("Files checked", "Critical", "Warning", "No issues found")

FOOTER = (
    "litmus checks how files are built and compares them with known attack patterns. "
    'It is not an antivirus: "No issues found" is not a guarantee.'
)

#: Plain words for file and script signatures found inside images.
PLAIN_KINDS: dict[str, str] = {
    "php": "PHP web code",
    "script": "web page script code",
    "iframe": "an embedded web page",
    "html": "a web page",
    "shebang": "a runnable script",
    "zip": "a ZIP archive",
    "rar": "a RAR archive",
    "7z": "a 7-Zip archive",
    "gzip": "compressed data",
    "pdf": "a PDF document",
    "pe": "a Windows program",
    "elf": "a Linux program",
    "macho": "a Mac program",
    "java_class_or_macho_fat": "a Java or Mac program",
}

_SVG_KINDS: dict[str, str] = {
    "script_element": "script code",
    "event_handler_attribute": "code that runs when the image is opened or clicked",
    "javascript_url": "links that run code",
    "data_html_url": "links that open a hidden web page",
    "iframe": "an embedded web page",
    "embed": "an embedded object",
    "object": "an embedded object",
}

_REGIONS: dict[str, str] = {
    "trailing_data": "after the end of the image",
    "zip_end_of_central_directory": "attached to the image",
}

#: (detector, category) -> one sentence: why this is suspicious.
WHY: dict[tuple[str, str], str] = {
    ("image_threats", "embedded_file_signature"): (
        "Images should contain only image data. Hidden code is a common way to slip "
        "harmful files past upload checks."
    ),
    ("image_threats", "trailing_data"): (
        "Image viewers ignore this area, so it is a common place to hide data."
    ),
    ("image_threats", "svg_active_content"): (
        "An image does not need code. This code can run when the image is opened in a "
        "browser, for example to steal logins or redirect visitors."
    ),
    ("image_threats", "type_mismatch"): (
        "Disguising a file as an image is a common way to get it past filters."
    ),
    ("image_threats", "svg_xml_entities"): (
        "These instructions can make a program read private files or use up its memory."
    ),
    ("image_threats", "decompression_bomb_risk"): (
        "A small file that claims a huge size can freeze or crash the programs that open it."
    ),
    ("image_threats", "malformed_container"): (
        "Broken files can crash or confuse the programs that open them."
    ),
    ("file_metadata", "malformed_container"): (
        "Broken files can crash or confuse the programs that open them."
    ),
    ("image_threats", "corrupt_chunk"): "The file was changed or damaged after it was made.",
    ("image_threats", "scan_limited"): (
        "Part of the file could not be checked, so content could be hidden there."
    ),
    ("unicode", "unicode_tag_char"): (
        "These characters show nothing on screen, but programs can still read them."
    ),
    ("unicode", "bidi_control"): (
        "Code can look different on screen from how it runs (a known attack called "
        '"Trojan Source").'
    ),
}
_WHY_SIGNATURE = "The pattern was written to catch real attacks of this kind."
_WHY_FALLBACK = "Ordinary files rarely contain this."

ACTIONS: dict[str, str] = {
    "critical": (
        "Do not open, share or publish this file. If it was uploaded to a website, remove it "
        "and tell your IT or security contact."
    ),
    "warning": (
        "Use this file only if you trust where it came from. Otherwise get a fresh copy, or "
        "make a cleaned copy with litmus."
    ),
    "unchecked": "Check this file again. Until then, treat it as unchecked.",
}


@dataclass(frozen=True)
class Issue:
    found: str
    why: str
    quote: str | None = None  # exactly what was hidden (readable text, bounded)
    also: str | None = None
    quote_more: int = 0  # characters cut from the quote
    binary_size: int | None = None  # hidden data is binary: summarise, do not quote


@dataclass(frozen=True)
class _Entry:
    name: str
    folder: str
    status: str  # "critical" | "warning"
    issues: tuple[Issue, ...]
    action: str


# --- Describing findings ------------------------------------------------------------


def _kinds_text(kinds: list[str]) -> str:
    words = [PLAIN_KINDS.get(k, k.replace("_", " ")) for k in kinds]
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


def _hits(f: Finding) -> list[dict[str, object]]:
    raw = f.details.get("hits")
    return [h for h in raw if isinstance(h, dict)] if isinstance(raw, list) else []


def _regions(f: Finding) -> set[str]:
    return {str(h.get("region")) for h in _hits(f)}


def _int(value: object) -> int:
    return value if isinstance(value, int) else 0


def _with_content(issue: Issue, trailing: Finding) -> Issue:
    """Quote the whole hidden area after the end of the image, if it was recorded."""
    d = trailing.details
    if d.get("content_kind") == "binary":
        return replace(issue, quote=None, quote_more=0, binary_size=_int(d.get("size")))
    if d.get("content"):
        return replace(issue, quote=str(d["content"]), quote_more=_int(d.get("content_more")))
    return issue


def _embedded(f: Finding, trailing: Finding | None = None) -> Issue:
    why = WHY[("image_threats", "embedded_file_signature")]
    hits = _hits(f)
    kinds: list[str] = []
    for h in hits:
        k = h.get("kind")
        if isinstance(k, str) and k not in kinds:
            kinds.append(k)
    if not kinds:
        return Issue(f.summary, why)
    regions = _regions(f)
    if len(regions) == 1:
        where = _REGIONS.get(next(iter(regions)), "inside the image's hidden information")
    else:
        where = "inside the image"
    text = _kinds_text(kinds)
    found = f"{text[0].upper()}{text[1:]} hidden {where}"
    size = trailing.details.get("size") if trailing is not None else None
    if isinstance(size, int):
        found += f" ({size} bytes)"
    issue = Issue(found + ".", why)
    first = next((h for h in hits if h.get("excerpt")), None)
    if first is not None:
        issue = replace(
            issue, quote=str(first["excerpt"]), quote_more=_int(first.get("excerpt_more"))
        )
    if trailing is not None:
        # The whole hidden area, not just the code that starts at the marker.
        issue = _with_content(issue, trailing)
    return issue


def _found_trailing(f: Finding) -> str:
    size = f.details.get("size")
    return f"{size} bytes of extra data after the end of the image." if size else f.summary


def _found_svg(f: Finding) -> str:
    kinds = f.details.get("kinds")
    if isinstance(kinds, dict) and kinds:
        words = [_SVG_KINDS.get(k, k.replace("_", " ")) for k in sorted(kinds)]
        return "The image contains " + "; ".join(words) + "."
    return f.summary


def _found_mismatch(f: Finding) -> str:
    declared, detected = f.details.get("declared"), f.details.get("detected")
    if declared and detected:
        real = PLAIN_KINDS.get(str(detected), str(detected))
        return f"Named as a {str(declared).upper()} image, but the file is {real}."
    return f.summary


def _found_bomb(f: Finding) -> str:
    w, h = f.details.get("width"), f.details.get("height")
    if isinstance(w, int) and isinstance(h, int):
        return f"The image claims to be {w:,} × {h:,} pixels."
    return f.summary


def _fixed(text: str) -> Callable[[Finding], str]:
    return lambda _f: text


_FOUND: dict[str, Callable[[Finding], str]] = {
    "trailing_data": _found_trailing,
    "svg_active_content": _found_svg,
    "type_mismatch": _found_mismatch,
    "decompression_bomb_risk": _found_bomb,
    "unicode_tag_char": _fixed("Invisible characters that carry a hidden message."),
    "svg_xml_entities": _fixed("Instructions that pull in outside data."),
    "malformed_container": _fixed("The file is damaged or incomplete."),
    "corrupt_chunk": _fixed("Parts of the image fail their built-in checks."),
    "scan_limited": _fixed("An unusually complex internal structure."),
    "bidi_control": _fixed("Invisible characters that change how the code is displayed."),
}


def describe(finding: Finding) -> Issue:
    """One plain-language line for a threat finding: what was found and why it matters."""
    if finding.evidence_class is EvidenceClass.KNOWN_SIGNATURE:
        name = _pattern_name(finding)
        excerpt = finding.details.get("excerpt")
        return Issue(
            f'Matches the known attack pattern "{name}".',
            _WHY_SIGNATURE,
            quote=str(excerpt) if excerpt else None,
            quote_more=_int(finding.details.get("excerpt_more")),
        )
    key = (finding.detector, finding.category)
    if key not in WHY:
        return Issue(finding.summary, _WHY_FALLBACK)
    if finding.category == "embedded_file_signature":
        return _embedded(finding)
    quote = None
    if finding.category == "unicode_tag_char":
        payload = finding.details.get("decoded_ascii_payload")
        quote = str(payload) if payload else None
    render = _FOUND.get(finding.category)
    issue = Issue(render(finding) if render else finding.summary, WHY[key], quote)
    if finding.category == "trailing_data":
        issue = _with_content(issue, finding)
    return issue


def _pattern_name(f: Finding) -> str:
    meta = f.details.get("meta")
    desc = meta.get("description") if isinstance(meta, dict) else None
    return str(desc or f.details.get("rule") or f.details.get("signature") or "unnamed")


def _issues(report: Report) -> list[Issue]:
    signatures = [
        f for f in report.inspection.findings if f.evidence_class is EvidenceClass.KNOWN_SIGNATURE
    ]
    threats = [
        f
        for f in report.inspection.findings
        if f.evidence_class is not EvidenceClass.KNOWN_SIGNATURE and level_of(f) is not None
    ]
    threats.sort(key=lambda f: 0 if level_of(f) is ThreatLevel.HIGH else 1)
    trailing = next((f for f in threats if f.category == "trailing_data"), None)
    # Hidden code that sits exactly in the trailing data: say it once, with the size.
    merged = trailing is not None and any(
        f.category == "embedded_file_signature" and _regions(f) == {"trailing_data"}
        for f in threats
    )
    issues: list[Issue] = []
    for f in threats:
        if merged and f is trailing:
            continue
        if merged and f.category == "embedded_file_signature" and trailing is not None:
            issue = _embedded(f, trailing)
        else:
            issue = describe(f)
        if all(issue.found != i.found for i in issues):
            issues.append(issue)
    if not signatures:
        return issues
    if not issues or level_of(threats[0]) is not ThreatLevel.HIGH:
        # The match is the most serious reason: show it first, on its own.
        matches = [describe(f) for f in signatures]
        if any(i.quote or i.binary_size is not None for i in issues):
            # Another issue already shows the hidden content: quote it once.
            matches = [replace(m, quote=None, quote_more=0) for m in matches]
        return matches + issues
    # A known-pattern match confirms the main issue: one short line, not a new bullet.
    names = list(dict.fromkeys(f'"{_pattern_name(f)}"' for f in signatures))
    noun = "pattern" if len(names) == 1 else "patterns"
    joined = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
    issues[0] = replace(issues[0], also=f"Also matches the known attack {noun} {joined}.")
    if issues[0].quote is None and issues[0].binary_size is None:
        sig = next((f for f in signatures if f.details.get("excerpt")), None)
        if sig is not None:
            issues[0] = replace(
                issues[0],
                quote=str(sig.details["excerpt"]),
                quote_more=_int(sig.details.get("excerpt_more")),
            )
    return issues


# --- Building the report ------------------------------------------------------------


def _split(path: str) -> tuple[str, str]:
    p = PurePath(path)
    parent = str(p.parent)
    return p.name or path, "" if parent in ("", ".") else parent


def _entries(batch: BatchReport, requested: Collection[str]) -> tuple[list[_Entry], dict[str, int]]:
    from .api import incomplete_reasons  # local: api imports pipeline

    entries: list[_Entry] = []
    counts = {"critical": 0, "warning": 0, "ok": 0}
    for report in batch.reports:
        level = assess(report).threat_level  # re-derive: pure, and works for 1.0 reports
        gaps = incomplete_reasons(report, requested)
        issues = _issues(report)
        if gaps:
            issues.append(
                Issue(
                    "The file could not be fully checked.",
                    "Some checks did not run, so something could be missed.",
                )
            )
        if level is ThreatLevel.HIGH:
            status = "critical"
        elif level is ThreatLevel.SUSPICIOUS or gaps:
            status = "warning"
        else:
            counts["ok"] += 1
            continue
        counts[status] += 1
        action = ACTIONS["unchecked"] if level is ThreatLevel.NONE_FOUND else ACTIONS[status]
        name, folder = _split(report.artifact.path or "uploaded file")
        entries.append(_Entry(name, folder, status, tuple(issues), action))
    for err in batch.errors:
        counts["warning"] += 1
        name, folder = _split(err.get("path", "unknown file"))
        problem = Issue(
            f"The file could not be read ({err.get('error', 'unknown error')}).",
            "litmus could not check it at all.",
        )
        entries.append(_Entry(name, folder, "warning", (problem,), ACTIONS["unchecked"]))
    entries.sort(key=lambda e: (e.status != "critical", e.name.lower(), e.folder))
    return entries, counts


def format_for_path(path: PurePath) -> str:
    """Report format from the file extension: ``html`` or ``markdown``."""
    suffix = path.suffix.lower()
    if suffix in {".html", ".htm"}:
        return "html"
    if suffix in {".md", ".markdown"}:
        return "markdown"
    raise ValueError(f"security report must end in .html or .md (got {path.name!r})")


def render_security_report(
    batch: BatchReport,
    *,
    fmt: str,
    generated_at: datetime | None = None,
    requested_engines: Collection[str] = (),
) -> str:
    """Render ``batch`` as a concise security report (``html`` or ``markdown``)."""
    entries, counts = _entries(batch, requested_engines)
    total = len(batch.reports) + len(batch.errors)
    numbers = (total, counts["critical"], counts["warning"], counts["ok"])
    when = (generated_at or datetime.now().astimezone()).strftime("%Y-%m-%d %H:%M %Z").strip()
    if fmt == "html":
        return _html(entries, numbers, when)
    if fmt == "markdown":
        return _markdown(entries, numbers, when)
    raise ValueError(f"unknown report format {fmt!r}; choose html or markdown")


# --- Markdown -----------------------------------------------------------------------


def _md(text: str) -> str:
    for ch in "\\`*_[]<>|":
        text = text.replace(ch, "\\" + ch)
    return text


def _markdown(entries: list[_Entry], numbers: tuple[int, ...], when: str) -> str:
    out = [
        "# Security report",
        "",
        f"litmus · {when}",
        "",
        "| " + " | ".join(METRIC_LABELS) + " |",
        "|---|---|---|---|",
        "| " + " | ".join(str(n) for n in numbers) + " |",
        "",
    ]
    if not entries:
        out += ["No issues found in the checked files.", ""]
    else:
        out += ["## Files that need attention", ""]
        for e in entries:
            label = "Critical" if e.status == "critical" else "Warning"
            out += [f"### {label} · {_md(e.name)}", ""]
            if e.folder:
                out += [f"Folder: {_md(e.folder)}", ""]
            for issue in e.issues:
                out.append(f"- **Found:** {_md(issue.found)}")
                if issue.quote:
                    fenced = issue.quote.replace("`" * 3, "'" * 3)  # cannot close the fence
                    out += ["", "```text", fenced, "```", ""]
                if issue.quote_more:
                    out.append(f"  - … {issue.quote_more:,} more characters not shown")
                if issue.binary_size is not None:
                    out.append(f"  - Binary data ({issue.binary_size:,} bytes), not readable text.")
                if issue.also:
                    out.append(f"  - {_md(issue.also)}")
                out.append(f"  - **Why it is suspicious:** {_md(issue.why)}")
            out += ["", f"**Recommended action:** {e.action}", ""]
    out += ["---", "", FOOTER, ""]
    return "\n".join(out)


# --- HTML ---------------------------------------------------------------------------

_CSS = """
*{box-sizing:border-box}
body{font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI Variable Text","Segoe UI",Roboto,
system-ui,sans-serif;color:#16213E;background:#fff;max-width:820px;margin:2.5rem auto;
padding:0 1.25rem;-webkit-print-color-adjust:exact;print-color-adjust:exact}
h1,h2,.metric b{font-family:"Avenir Next","Avenir","Segoe UI Variable Display","Segoe UI",
system-ui,sans-serif;font-weight:600}
header{display:flex;justify-content:space-between;align-items:center;gap:.5rem 1rem;flex-wrap:wrap;
border-bottom:1px solid #DCE1EA;padding-bottom:.9rem;margin-bottom:1.5rem}
.brand{display:flex;align-items:center;gap:.65rem}
.mark{width:13px;height:23px;flex:0 0 auto}
.m-paper{fill:#fff;stroke:#16213E;stroke-width:1.5}
.m-dev{fill:#3B4CC0}
h1{font-size:1.5rem;margin:0;letter-spacing:-.015em;line-height:1.2}
.meta{color:#5A6478;font-size:.85rem}
.metrics{display:grid;grid-template-columns:repeat(4,1fr);gap:.75rem;margin-bottom:2rem}
.metric{position:relative;overflow:hidden;border:1px solid #DCE1EA;border-radius:12px;
padding:1.05rem 1rem .8rem}
.metric::before{content:"";position:absolute;left:0;right:0;top:0;height:6px;background:#5A6478}
.metric b{display:block;font-size:1.9rem;line-height:1.1}
.metric span{color:#5A6478;font-size:.85rem}
.metric.critical::before{background:#C8323F}.metric.warning::before{background:#B97A12}
.metric.ok::before{background:#3B4CC0}
.metric.critical b{color:#A12631}.metric.warning b{color:#8A5A08}.metric.ok b{color:#3B4CC0}
h2{font-size:1.1rem;margin:0 0 .8rem}
.allclear{border:1px solid #DCE1EA;border-left:4px solid #3B4CC0;border-radius:8px;
padding:.8rem 1rem;margin:0}
.file{border:1px solid #DCE1EA;border-left:4px solid #B97A12;border-radius:8px;
padding:.85rem 1.1rem;margin:0 0 .8rem;break-inside:avoid}
.file.critical{border-left-color:#C8323F}
.head{display:flex;gap:.6rem;align-items:center;flex-wrap:wrap}
.tag{font-size:.78rem;font-weight:600;line-height:1.5;border-radius:999px;padding:0 .6rem;
color:#8A5A08;background:#FBF3E4}
.critical .tag{color:#A12631;background:#FBEDEE}
.name{font-weight:600;word-break:break-all}
.folder{color:#5A6478;font-size:.8rem;word-break:break-all;margin:.15rem 0 .4rem}
ul{margin:.3rem 0 .5rem;padding-left:1.1rem}
li{margin:.4rem 0}
.found{font-weight:600}
.quote{display:block;font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
background:#F5F7FA;border:1px solid #DCE1EA;border-radius:8px;padding:.45rem .65rem;
margin:.35rem 0;white-space:pre-wrap;word-break:break-all}
.more,.binary{display:block;color:#5A6478;font-size:.85rem;margin:0 0 .3rem}
.found,.why,.also{display:block}
.why{color:#48526A}
.also{color:#5A6478;font-size:.88rem}
.action{margin:.5rem 0 0;padding-top:.5rem;border-top:1px solid #DCE1EA;font-size:.92rem}
footer{margin-top:2rem;color:#5A6478;font-size:.8rem;border-top:1px solid #DCE1EA;
padding-top:.7rem}
@media print{body{margin:0 auto}.metric,.file{break-inside:avoid}}
@media (max-width:560px){.metrics{grid-template-columns:repeat(2,1fr)}}
"""

_METRIC_CLASSES = ("total", "critical", "warning", "ok")


def _e(text: object) -> str:
    return html.escape(str(text), quote=True)


def _html(entries: list[_Entry], numbers: tuple[int, ...], when: str) -> str:
    p: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        # The report must never run code, even when shown inside the web app.
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>Security report</title>",
        f"<style>{_CSS}</style></head><body>",
        '<header><div class="brand">'
        # The litmus strip mark, same as the web app. Inline, no links.
        '<svg class="mark" viewBox="0 0 16 28" aria-hidden="true">'
        '<rect class="m-paper" x="1" y="1" width="14" height="26" rx="3.5"/>'
        '<path class="m-dev" d="M1.75 15h12.5v8.5a2.75 2.75 0 0 1-2.75 2.75h-7'
        'a2.75 2.75 0 0 1-2.75-2.75z"/></svg>'
        "<h1>Security report</h1></div>"
        f'<span class="meta">litmus · {_e(when)}</span></header>',
        '<section class="metrics">',
    ]
    for cls, n, label in zip(_METRIC_CLASSES, numbers, METRIC_LABELS, strict=True):
        p.append(f'<div class="metric {cls}"><b>{n}</b><span>{_e(label)}</span></div>')
    p.append("</section>")

    if not entries:
        p.append('<p class="allclear">No issues found in the checked files.</p>')
    else:
        p.append("<h2>Files that need attention</h2>")
        for e in entries:
            label = "Critical" if e.status == "critical" else "Warning"
            p.append(f'<article class="file {e.status}">')
            p.append(
                f'<div class="head"><span class="tag">{label}</span>'
                f'<span class="name">{_e(e.name)}</span></div>'
            )
            if e.folder:
                p.append(f'<div class="folder">{_e(e.folder)}</div>')
            p.append("<ul>")
            for issue in e.issues:
                quote = f'<pre class="quote">{_e(issue.quote)}</pre>' if issue.quote else ""
                if issue.quote_more:
                    quote += (
                        f'<span class="more">… {issue.quote_more:,} more characters '
                        "not shown</span>"
                    )
                if issue.binary_size is not None:
                    quote += (
                        f'<span class="binary">Binary data ({issue.binary_size:,} bytes), '
                        "not readable text.</span>"
                    )
                also = f'<span class="also">{_e(issue.also)}</span>' if issue.also else ""
                p.append(
                    f'<li><span class="found">{_e(issue.found)}</span>{quote}{also}'
                    f'<span class="why">{_e(issue.why)}</span></li>'
                )
            p.append("</ul>")
            p.append(f'<p class="action"><b>Recommended action:</b> {_e(e.action)}</p>')
            p.append("</article>")

    p += [f"<footer>{_e(FOOTER)}</footer>", "</body></html>", ""]
    return "\n".join(p)
