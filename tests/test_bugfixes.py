"""Regression tests for bugs recorded in the 2026-12-03 code read (batch D)."""

from __future__ import annotations

import json
import os
import socket
import stat
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import build_docx, build_png
from litmus import TransformOptions, analyze, load_bytes
from litmus.cli import app
from litmus.inspectors.office_metadata import OfficeMetadataInspector
from litmus.io import SafeWriteError, safe_write
from litmus.server import _Handler

runner = CliRunner()
ROOT = Path(__file__).resolve().parent.parent


# --- Office: author/company is personal even without custom properties ---------


def test_office_author_without_custom_props_is_a_warning() -> None:
    art = load_bytes(build_docx(custom=False), path=Path("a.docx"))
    (finding,) = OfficeMetadataInspector().inspect(art).findings
    assert finding.severity.value == "warning"
    assert finding.summary.endswith("including author/company information")


def test_office_without_personal_fields_is_a_notice() -> None:
    art = load_bytes(build_docx(author="", company="", custom=False), path=Path("a.docx"))
    findings = OfficeMetadataInspector().inspect(art).findings
    assert [f.severity.value for f in findings] == ["notice"]


# --- safe_write: permissions and backup symlinks --------------------------------


def test_in_place_write_keeps_file_mode(tmp_path: Path) -> None:
    target = tmp_path / "run.sh"
    target.write_bytes(b"old")
    target.chmod(0o755)
    safe_write(target, b"new")
    assert stat.S_IMODE(target.stat().st_mode) == 0o755
    assert target.read_bytes() == b"new"


def test_new_file_gets_umask_default_mode_not_0600(tmp_path: Path) -> None:
    old = os.umask(0o022)
    try:
        target = tmp_path / "out.txt"
        safe_write(target, b"x")
    finally:
        os.umask(old)
    assert stat.S_IMODE(target.stat().st_mode) == 0o644


def test_backup_through_symlink_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "a.txt"
    target.write_bytes(b"original")
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"keep me")
    (tmp_path / "a.txt.bak").symlink_to(victim)
    with pytest.raises(SafeWriteError, match="symlink"):
        safe_write(target, b"new", backup=True)
    assert victim.read_bytes() == b"keep me"
    assert target.read_bytes() == b"original"


# --- CLI ----------------------------------------------------------------------


def test_report_on_binary_file_is_a_usage_error(tmp_path: Path) -> None:
    p = tmp_path / "x.png"
    p.write_bytes(build_png())
    result = runner.invoke(app, ["report", str(p)])
    assert result.exit_code == 2
    assert "error: cannot read report" in result.output


def test_unknown_profile_is_rejected_before_any_file_is_written(tmp_path: Path) -> None:
    png = tmp_path / "a.png"
    original = build_png(text={"Author": "Jane"})
    png.write_bytes(original)
    (tmp_path / "b.txt").write_text("hello\n", encoding="utf-8")
    result = runner.invoke(app, ["transform", str(tmp_path), "--profile", "bogus", "--in-place"])
    assert result.exit_code == 2
    assert "unknown profile 'bogus'" in result.output
    assert png.read_bytes() == original


def test_unknown_profile_is_rejected_for_a_binary_file(tmp_path: Path) -> None:
    png = tmp_path / "a.png"
    png.write_bytes(build_png())
    result = runner.invoke(app, ["transform", str(png), "--profile", "bogus", "--json"])
    assert result.exit_code == 2


def test_pipeline_rejects_unknown_profile_for_binary() -> None:
    art = load_bytes(build_png(), path=Path("a.png"))
    with pytest.raises(KeyError, match="unknown profile"):
        analyze(art, options=TransformOptions(profile="bogus"))


# --- Server: hostile Content-Length --------------------------------------------


def _raw_post(headers: str, body: bytes = b"") -> bytes:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            request = f"POST /api/analyze HTTP/1.1\r\nHost: localhost\r\n{headers}\r\n"
            sock.sendall(request.encode() + body)
            sock.shutdown(socket.SHUT_WR)
            chunks = []
            while chunk := sock.recv(65536):
                chunks.append(chunk)
            return b"".join(chunks)
    finally:
        httpd.shutdown()
        httpd.server_close()


@pytest.mark.parametrize("value", ["abc", "-1", "1.5"])
def test_invalid_content_length_is_a_400(value: str) -> None:
    response = _raw_post(f"Content-Length: {value}\r\n", b"{}")
    status_line = response.split(b"\r\n", 1)[0]
    assert b" 400 " in status_line
    assert b"invalid Content-Length" in response


# --- Code: .tsx files use the TSX grammar -------------------------------------


def test_tsx_with_jsx_is_cleaned_not_rejected() -> None:
    pytest.importorskip("tree_sitter_language_pack")
    src = "export const A = () => <div className='a'>hi</div>;   \n"
    art = load_bytes(src.encode(), path=Path("a.tsx"))
    report, out = analyze(art, options=TransformOptions())
    assert report.transformation.accepted, report.transformation.rejected_reason
    assert out == b"export const A = () => <div className='a'>hi</div>;\n"


# --- GitHub Action installs the published distribution name -------------------


def test_action_installs_the_distribution_name() -> None:
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    action = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert 'name = "litmus-cli"' in pyproject
    assert '"litmus-cli @ git+' in action
    assert "provenance inspect" not in action
    assert "ref of provenance" not in action


def test_saved_report_still_round_trips(tmp_path: Path) -> None:
    p = tmp_path / "r.json"
    art = load_bytes(b"hello\n", path=Path("a.txt"))
    report, _ = analyze(art)
    p.write_text(json.dumps(report.model_dump(mode="json")), encoding="utf-8")
    result = runner.invoke(app, ["report", str(p)])
    assert result.exit_code == 0


# --- Code refusals name the real cause ------------------------------------------


def _clean_py(src: str, **opts: object) -> tuple[object, bytes]:
    art = load_bytes(src.encode(), path=Path("m.py"))
    return analyze(art, options=TransformOptions(**opts))  # type: ignore[arg-type]


def test_broken_original_is_blamed_not_the_transform() -> None:
    report, out = _clean_py("def f(:\n    pass   \n")
    tr = report.transformation  # type: ignore[attr-defined]
    assert not tr.accepted
    assert "original source code does not parse" in tr.rejected_reason
    assert "no longer parses" not in tr.rejected_reason


def test_broken_original_stays_refused_under_force() -> None:
    report, _ = _clean_py("def f(:\n    pass   \n", force_code=True)
    assert not report.transformation.accepted  # type: ignore[attr-defined]


def test_clean_that_repairs_the_original_is_refused_but_overridable() -> None:
    src = "a\u200bb = 1\n"
    report, _ = _clean_py(src)
    tr = report.transformation  # type: ignore[attr-defined]
    assert not tr.accepted
    assert "original source code does not parse" in tr.rejected_reason
    assert "--force" in tr.rejected_reason
    forced, out = _clean_py(src, force_code=True)
    assert forced.transformation.accepted  # type: ignore[attr-defined]
    assert out == b"ab = 1\n"


def test_text_check_failure_on_proven_code_names_the_check() -> None:
    report, _ = _clean_py("x = 1   \n", min_lexical_similarity=1.5)
    tr = report.transformation  # type: ignore[attr-defined]
    vr = report.validation  # type: ignore[attr-defined]
    assert not tr.accepted
    assert tr.rejected_reason.startswith("validation failed: lexical_similarity")
    assert "No structural validator" not in tr.rejected_reason
    assert vr.all_passed is False


def test_parses_before_is_reported() -> None:
    report, _ = _clean_py("x = 1   \n")
    names = [c.name for c in report.validation.checks]  # type: ignore[attr-defined]
    assert "code_parses_before" in names
    assert report.transformation.accepted  # type: ignore[attr-defined]


# --- Suffixes ignore trailing dots/spaces (Windows drops them on save) ----------


@pytest.mark.parametrize("name", ["a.svg.", "a.svg ", "a.SVG. .", "a.svg"])
def test_svg_with_trailing_dots_or_spaces_is_routed_as_svg(name: str) -> None:
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><rect/></svg>'
    art = load_bytes(svg, path=Path(name))
    assert art.ref.media_type == "image/svg+xml"
    report, out = analyze(art, options=TransformOptions())
    assert report.transformation.accepted
    assert b"<script" not in out


def test_code_suffix_with_trailing_dot_is_still_code() -> None:
    assert load_bytes(b"x = 1\n", path=Path("m.py.")).ref.language == "python"
