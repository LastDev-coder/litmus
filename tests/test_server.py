from __future__ import annotations

import base64
import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from conftest import build_jpeg, build_png
from litmus.server import _bind_free_port, _Handler, build_result

# --- pure core logic (no sockets) ------------------------------------------


def test_build_result_inspect_reports_findings() -> None:
    result = build_result("note.txt", "hi\u200bthere".encode(), mode="inspect")
    cats = [f["category"] for f in result["report"]["inspection"]["findings"]]
    assert "zero_width" in cats
    assert "output_base64" not in result  # inspect never returns bytes


def test_build_result_clean_returns_downloadable_output() -> None:
    result = build_result("note.txt", "hi\u200bthere".encode(), mode="clean")
    assert result["report"]["transformation"]["accepted"] is True
    decoded = base64.b64decode(result["output_base64"]).decode("utf-8")
    assert decoded == "hithere\n"  # standard profile also ensures a final newline
    assert result["output_name"] == "note.txt"


def test_build_result_clean_noop_offers_no_download() -> None:
    result = build_result("clean.txt", b"already clean\n", mode="clean")
    # Nothing changed, so there is nothing to download.
    assert "output_base64" not in result


def test_build_result_clean_image_strips_metadata() -> None:
    png = build_png(text={"Author": "x"}, c2pa=True)
    result = build_result("a.png", png, mode="clean")
    assert result["report"]["transformation"]["accepted"] is True
    out = base64.b64decode(result["output_base64"])
    assert b"Author" not in out and len(out) < len(png)


def test_build_result_clean_code_refused_stays_report_only() -> None:
    result = build_result("a.py", 'x = "a\u200bb"\n'.encode(), mode="clean")
    assert result["report"]["transformation"]["accepted"] is False
    assert "output_base64" not in result


def test_build_result_inspect_includes_security_verdict() -> None:
    result = build_result("a.png", build_png(), mode="inspect")
    security = result["report"]["security"]
    assert security["threat_level"] == "none_found"
    assert "not proof" in security["note"]
    assert security["engines"][0] == "structural"


def test_build_result_inspect_flags_jpeg_with_appended_php_as_high() -> None:
    data = build_jpeg() + b"<?php system($_GET['c']); ?>"
    result = build_result("photo.jpg", data, mode="inspect")
    security = result["report"]["security"]
    assert security["threat_level"] == "high"
    assert any(r["category"] == "embedded_file_signature" for r in security["reasons"])
    assert "output_base64" not in result  # inspect still never returns bytes


# --- one real HTTP round-trip ----------------------------------------------


def test_http_round_trip() -> None:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        # index page
        with urllib.request.urlopen(f"{base}/", timeout=5) as resp:  # noqa: S310 - loopback only
            assert resp.status == 200
            assert b"litmus" in resp.read()
        # analyze endpoint
        body = json.dumps(
            {
                "name": "n.txt",
                "data_base64": base64.b64encode("a\u200bb".encode()).decode(),
                "mode": "clean",
            }
        ).encode()
        req = urllib.request.Request(
            f"{base}/api/analyze", data=body, headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 - loopback only
            payload = json.loads(resp.read())
        assert base64.b64decode(payload["output_base64"]).decode() == "ab\n"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def test_bad_json_is_a_400() -> None:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/analyze",
            data=b"not json",
            headers={"Content-Type": "application/json"},
        )
        try:
            urllib.request.urlopen(req, timeout=5)  # noqa: S310 - loopback only
            raised = False
        except urllib.error.HTTPError as exc:
            raised = exc.code == 400
        assert raised
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def test_bind_free_port_steps_past_a_busy_port() -> None:
    """When the requested port is taken, the server picks the next free one."""
    blocker = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    busy = blocker.server_address[1]
    try:
        httpd, chosen = _bind_free_port("127.0.0.1", busy)
        try:
            assert chosen != busy  # stepped past the occupied port
            assert busy < chosen < busy + 20
        finally:
            httpd.server_close()
    finally:
        blocker.server_close()


def test_bind_free_port_uses_the_requested_port_when_free() -> None:
    probe = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    free = probe.server_address[1]
    probe.server_close()  # release it so the requested port is available
    httpd, chosen = _bind_free_port("127.0.0.1", free)
    try:
        assert chosen == free
    finally:
        httpd.server_close()


# --- Security report export (web UI "Export report (PDF)") ------------------------

from litmus.server import MAX_REPORT_FILES, build_security_report  # noqa: E402

_PHP = b"<?php system($_GET['c']); ?>"


def _reports(*items: tuple[str, bytes]) -> list[dict[str, object]]:
    return [build_result(name, data, mode="inspect")["report"] for name, data in items]


def test_build_security_report_returns_printable_html() -> None:
    reports = _reports(("avatar.jpg", build_jpeg() + _PHP), ("logo.png", build_png()))
    html = build_security_report({"reports": reports})["html"]
    assert html.startswith("<!DOCTYPE html>")
    assert "Files that need attention" in html and "avatar.jpg" in html
    assert "logo.png" not in html  # files with no issues are counted, not listed


def test_build_security_report_escapes_hostile_names() -> None:
    reports = _reports(('"><script>alert(1)</script>.jpg', build_jpeg() + _PHP))
    html = build_security_report({"reports": reports})["html"]
    assert "<script>alert(1)" not in html


@pytest.mark.parametrize(
    "payload",
    [{}, {"reports": "x"}, {"reports": [{"not": "a report"}]}, {"reports": []}],
)
def test_build_security_report_rejects_bad_payloads(payload: dict[str, object]) -> None:
    with pytest.raises((KeyError, ValueError, TypeError)):
        build_security_report(payload)


def test_build_security_report_limits_file_count() -> None:
    one = _reports(("a.png", build_png()))[0]
    with pytest.raises(ValueError, match="too many"):
        build_security_report({"reports": [one] * (MAX_REPORT_FILES + 1)})


def _post(path: str, body: bytes) -> tuple[int, dict[str, object]]:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{httpd.server_address[1]}{path}",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 - loopback only
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read())
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_security_report_route_round_trip() -> None:
    reports = _reports(("avatar.jpg", build_jpeg() + _PHP))
    status, body = _post("/api/security-report", json.dumps({"reports": reports}).encode())
    assert status == 200
    assert "Critical" in str(body["html"])


def test_security_report_route_rejects_bad_json() -> None:
    status, body = _post("/api/security-report", b"{not json")
    assert status == 400
    assert "error" in body
