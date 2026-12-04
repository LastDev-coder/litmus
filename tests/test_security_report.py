"""Plain-language security report export (HTML / Markdown) — concise layout."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from html import unescape as html_unescape
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import build_jpeg, build_png
from litmus import analyze, load_bytes
from litmus.cli import app
from litmus.model import BatchReport, EvidenceClass, Finding, InspectorStatus, Report
from litmus.security import _RULES
from litmus.security_report import (
    METRIC_LABELS,
    PLAIN_KINDS,
    WHY,
    describe,
    format_for_path,
    render_security_report,
)

runner = CliRunner()
WHEN = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)
PHP = b"<?php system($_GET['c']); ?>"


def _report(data: bytes, name: str) -> Report:
    report, _ = analyze(load_bytes(data, path=Path(name)))
    return report


def _batch(*reports: Report, errors: list[dict[str, str]] | None = None) -> BatchReport:
    return BatchReport(reports=list(reports), errors=errors or [])


def _mixed() -> BatchReport:
    return _batch(
        _report(build_jpeg() + PHP, "uploads/avatar.jpg"),
        _report(build_jpeg() + b"tail", "uploads/photo.jpg"),
        _report(build_png(), "uploads/logo.png"),
    )


# --- Wording coverage -----------------------------------------------------------


@pytest.mark.parametrize("key", sorted(_RULES))
def test_every_threat_rule_has_a_reason(key: tuple[str, str]) -> None:
    assert WHY[key].strip()


def test_every_signature_kind_has_plain_words() -> None:
    from litmus import image_structure as s

    kinds = {k for k, _ in s._SIGNATURES_ANYWHERE + s._SIGNATURES_AT_START + s._TEXT_MARKERS}
    assert kinds | {"shebang"} <= set(PLAIN_KINDS)


def test_known_signature_match_is_described() -> None:
    finding = (
        _report(build_jpeg(), "a.jpg")
        .inspection.findings[0]
        .model_copy(
            update={
                "detector": "yara",
                "category": "signature_match",
                "evidence_class": EvidenceClass.KNOWN_SIGNATURE,
                "details": {"rule": "litmus_php_in_image", "meta": {"description": "PHP code"}},
            }
        )
    )
    issue = describe(finding)
    assert "known attack pattern" in issue.found.lower()
    assert "PHP code" in issue.found


def test_unknown_category_falls_back_to_summary() -> None:
    f = _report(build_jpeg() + PHP, "a.jpg").inspection.findings[-1]
    issue = describe(f.model_copy(update={"category": "brand_new_check"}))
    assert f.summary in issue.found and issue.why


# --- Layout -----------------------------------------------------------------------


def test_exactly_four_metrics_with_honest_fourth_label() -> None:
    assert METRIC_LABELS == ("Files checked", "Critical", "Warning", "No issues found")
    html = render_security_report(_mixed(), fmt="html", generated_at=WHEN)
    metrics = re.findall(r'<div class="metric [a-z]+"><b>(\d+)</b><span>([^<]+)</span>', html)
    assert metrics == [
        ("3", "Files checked"),
        ("1", "Critical"),
        ("1", "Warning"),
        ("1", "No issues found"),
    ]
    assert not re.search(r"\bsafe\b", html.lower().split("not a guarantee")[0])


def test_only_unsafe_files_are_detailed_critical_first() -> None:
    html = render_security_report(_mixed(), fmt="html", generated_at=WHEN)
    details = html[html.index("Files that need attention") :]
    assert details.index("avatar.jpg") < details.index("photo.jpg")
    assert "logo.png" not in html  # files with no issues are only counted


def test_each_file_shows_name_hidden_content_why_and_one_action() -> None:
    html = render_security_report(_mixed(), fmt="html", generated_at=WHEN)
    card = html[html.index("avatar.jpg") : html.index("photo.jpg")]
    assert "uploads" in card  # folder, shown small
    assert "PHP web code" in card and "after the end of the image" in card
    assert "&lt;?php system($_GET[&#x27;c&#x27;]); ?&gt;" in card  # exact hidden text
    assert card.count('class="why"') >= 1
    assert card.count('class="action"') == 1


def test_trailing_data_and_its_payload_are_merged_into_one_line() -> None:
    html = render_security_report(
        _batch(_report(build_jpeg() + PHP, "a.jpg")), fmt="html", generated_at=WHEN
    )
    assert html.count('class="found"') == 1
    assert f"({len(PHP)} bytes)" in html


def test_no_technical_noise() -> None:
    html = render_security_report(_mixed(), fmt="html", generated_at=WHEN)
    for noise in (
        "image_threats",
        "embedded_file_signature",
        "trailing_data",
        "sha256",
        "offset",
        "Act now",
        "What could happen",
        "Details for each file",
    ):
        assert noise not in html, noise


def test_all_clear_report() -> None:
    md = render_security_report(_batch(_report(build_png(), "a.png")), fmt="markdown")
    assert "No issues found in the checked files." in md
    assert "Files that need attention" not in md
    assert "not a guarantee" in md


def test_incomplete_scans_and_unreadable_files_count_as_warnings() -> None:
    report = _report(build_png(), "a.png")
    report.inspection.inspectors.append(
        InspectorStatus(name="image_threats", ran=False, reason="RuntimeError: boom", error=True)
    )
    batch = _batch(report, errors=[{"path": "big.png", "error": "too large"}])
    html = render_security_report(batch, fmt="html", generated_at=WHEN)
    metrics = {label: int(n) for n, label in re.findall(r"<b>(\d+)</b><span>([^<]+)</span>", html)}
    assert metrics == {"Files checked": 2, "Critical": 0, "Warning": 2, "No issues found": 0}
    assert "could not be fully checked" in html and "could not be read" in html


def test_html_is_self_contained_and_blocks_scripts() -> None:
    html = render_security_report(_mixed(), fmt="html")
    assert "default-src 'none'; style-src 'unsafe-inline'" in html
    body = html.split("</head>", 1)[1]
    assert "<script" not in body.lower()
    assert not re.search(r"(src|href)\s*=", html, re.IGNORECASE)
    assert "http://" not in html and "https://" not in html


def test_hostile_names_and_excerpts_are_escaped() -> None:
    name = '"><img src=x onerror=alert(1)>.jpg'
    payload = b"<?php echo '<script>alert(2)</script>'; ?>"
    html = render_security_report(_batch(_report(build_jpeg() + payload, name)), fmt="html")
    assert "<img src=x" not in html and "<script>alert(2)" not in html


def test_markdown_mirrors_the_layout() -> None:
    md = render_security_report(_mixed(), fmt="markdown", generated_at=WHEN)
    assert md.startswith("# Security report")
    assert "| Files checked | Critical | Warning | No issues found |" in md
    assert "| 3 | 1 | 1 | 1 |" in md
    assert "## Files that need attention" in md
    assert "**Why it is suspicious:**" in md
    assert "**Recommended action:**" in md
    assert "logo.png" not in md


def test_report_is_deterministic() -> None:
    a = render_security_report(_mixed(), fmt="html", generated_at=WHEN)
    assert a == render_security_report(_mixed(), fmt="html", generated_at=WHEN)


def test_format_is_chosen_by_extension() -> None:
    assert format_for_path(Path("r.html")) == "html"
    assert format_for_path(Path("r.HTM")) == "html"
    assert format_for_path(Path("r.md")) == "markdown"
    with pytest.raises(ValueError, match=r"\.html or \.md"):
        format_for_path(Path("r.pdf"))


# --- CLI ------------------------------------------------------------------------


def test_inspect_writes_security_report(tmp_path: Path) -> None:
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "avatar.jpg").write_bytes(build_jpeg() + PHP)
    out = tmp_path / "report.html"
    result = runner.invoke(app, ["inspect", str(tmp_path / "in"), "--security-report", str(out)])
    assert result.exit_code == 0
    assert f"security report written to {out}" in result.output
    assert "Files that need attention" in out.read_text(encoding="utf-8")


def test_unknown_report_extension_fails_before_scanning(tmp_path: Path) -> None:
    (tmp_path / "a.png").write_bytes(build_png())
    out = tmp_path / "r.pdf"
    result = runner.invoke(app, ["inspect", str(tmp_path / "a.png"), "--security-report", str(out)])
    assert result.exit_code == 2
    assert not out.exists()


def test_report_target_symlink_is_refused(tmp_path: Path) -> None:
    (tmp_path / "a.png").write_bytes(build_png())
    victim = tmp_path / "victim.md"
    victim.write_text("keep", encoding="utf-8")
    link = tmp_path / "r.md"
    link.symlink_to(victim)
    result = runner.invoke(
        app, ["inspect", str(tmp_path / "a.png"), "--security-report", str(link)]
    )
    assert result.exit_code == 2
    assert victim.read_text(encoding="utf-8") == "keep"


def test_report_command_exports_from_saved_json(tmp_path: Path) -> None:
    saved = tmp_path / "scan.json"
    saved.write_text(_mixed().model_dump_json(), encoding="utf-8")
    out = tmp_path / "r.md"
    result = runner.invoke(app, ["report", str(saved), "--security-report", str(out)])
    assert result.exit_code == 0, result.output
    assert "## Files that need attention" in out.read_text(encoding="utf-8")


def test_saved_schema_1_0_report_without_verdict_is_assessed(tmp_path: Path) -> None:
    data = json.loads(_report(build_jpeg() + PHP, "a.jpg").model_dump_json())
    data.pop("security")
    data["schema_version"] = "1.0"
    saved = tmp_path / "old.json"
    saved.write_text(json.dumps(data), encoding="utf-8")
    out = tmp_path / "r.md"
    result = runner.invoke(app, ["report", str(saved), "--security-report", str(out)])
    assert result.exit_code == 0, result.output
    assert "| 1 | 1 | 0 | 0 |" in out.read_text(encoding="utf-8")


def test_signature_match_is_folded_into_the_main_issue() -> None:
    report = _report(build_jpeg() + PHP, "a.jpg")
    yara = report.inspection.findings[-1].model_copy(
        update={
            "detector": "yara",
            "category": "signature_match",
            "evidence_class": EvidenceClass.KNOWN_SIGNATURE,
            "details": {"meta": {"description": "PHP code inside an image file"}},
        }
    )
    report.inspection.findings.append(yara)
    html = render_security_report(_batch(report), fmt="html", generated_at=WHEN)
    assert html.count('class="found"') == 1
    assert (
        "Also matches the known attack pattern &quot;PHP code inside an image file&quot;." in html
    )
    only = _report(build_png(), "b.png")
    only.inspection.findings.append(yara)
    html2 = render_security_report(_batch(only), fmt="html", generated_at=WHEN)
    assert html2.count('class="found"') == 1
    assert "Matches the known attack pattern &quot;PHP code inside an image file&quot;." in html2


def test_no_line_break_between_quote_and_reason() -> None:
    html = render_security_report(_batch(_report(build_jpeg() + PHP, "a.jpg")), fmt="html")
    assert "</code><br>" not in html and "<br>" not in html


def test_signature_is_its_own_first_line_when_other_issues_are_only_warnings() -> None:
    report = _report(build_jpeg() + b"tail", "a.jpg")  # trailing data only: a warning
    yara = report.inspection.findings[-1].model_copy(
        update={
            "detector": "yara",
            "category": "signature_match",
            "evidence_class": EvidenceClass.KNOWN_SIGNATURE,
            "details": {"meta": {"description": "PHP code inside an image file"}},
        }
    )
    report.inspection.findings.append(yara)
    html = render_security_report(_batch(report), fmt="html", generated_at=WHEN)
    founds = re.findall(r'<span class="found">([^<]+)</span>', html)
    assert founds[0].startswith("Matches the known attack pattern")
    assert "Also matches" not in html


# --- Full hidden content ---------------------------------------------------------------

MULTI = b"<?php\n$c = $_GET['c'];\nsystem($c);\necho 'done';\n?>"


def test_multi_line_hidden_code_is_shown_in_full_with_line_breaks() -> None:
    html = render_security_report(_batch(_report(build_jpeg() + MULTI, "a.jpg")), fmt="html")
    block = re.search(r'<pre class="quote">(.*?)</pre>', html, re.S)
    assert block is not None
    assert block.group(1) == (
        "&lt;?php\n$c = $_GET[&#x27;c&#x27;];\nsystem($c);\necho &#x27;done&#x27;;\n?&gt;"
    )
    md = render_security_report(_batch(_report(build_jpeg() + MULTI, "a.jpg")), fmt="markdown")
    assert "```text\n<?php\n$c = $_GET['c'];\nsystem($c);\necho 'done';\n?>\n```" in md


def test_hidden_text_without_a_known_marker_is_still_shown() -> None:
    msl = b'\n<?xml version="1.0"?>\n<image><read filename="caption:x"/></image>\n'
    html = render_security_report(_batch(_report(build_jpeg() + msl, "a.jpg")), fmt="html")
    assert '<pre class="quote">&lt;?xml version=&quot;1.0&quot;?&gt;\n&lt;image&gt;' in html


def test_binary_hidden_data_is_summarised() -> None:
    blob = b"PK\x03\x04" + bytes(range(256)) * 2
    html = render_security_report(_batch(_report(build_jpeg() + blob, "a.jpg")), fmt="html")
    assert f"Binary data ({len(blob)} bytes), not readable text." in html
    assert '<pre class="quote">' not in html


def test_very_long_hidden_code_is_cut_with_a_note() -> None:
    long = b"<?php\n" + b"echo 'x';\n" * 600 + b"?>"
    html = render_security_report(_batch(_report(build_jpeg() + long, "a.jpg")), fmt="html")
    block = re.search(r'<pre class="quote">(.*?)</pre>', html, re.S)
    assert block is not None
    assert "more characters not shown" in html
    assert len(html_unescape(block.group(1))) == 4000


def test_known_pattern_match_alone_quotes_the_matched_text() -> None:
    report = _report(build_png(), "b.png")
    report.inspection.findings.append(
        Finding(
            detector="yara",
            category="signature_match",
            evidence_class=EvidenceClass.KNOWN_SIGNATURE,
            summary="YARA rule matched",
            details={
                "meta": {"description": "PHP code inside an image file"},
                "excerpt": "<?php system($_GET[0]); ?>",
            },
        )
    )
    html = render_security_report(_batch(report), fmt="html")
    assert '<pre class="quote">&lt;?php system($_GET[0]); ?&gt;</pre>' in html


def test_hidden_content_is_quoted_once_per_file() -> None:
    msl = b'\n<?xml version="1.0"?>\n<image><read filename="caption:x"/></image>\n'
    report = _report(build_jpeg() + msl, "a.jpg")
    report.inspection.findings.append(
        Finding(
            detector="yara",
            category="signature_match",
            evidence_class=EvidenceClass.KNOWN_SIGNATURE,
            summary="YARA rule matched",
            details={"meta": {"description": "ImageTragick"}, "excerpt": msl.decode().strip()},
        )
    )
    html = render_security_report(_batch(report), fmt="html")
    assert html.count('<pre class="quote">') == 1
