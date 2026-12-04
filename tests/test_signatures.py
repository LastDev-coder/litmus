"""Opt-in known-signature engines: YARA (yara-python) and ClamAV (local clamscan).

ClamAV is never needed here: a fake ``clamscan`` script on PATH emulates it.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from conftest import build_png
from litmus.artifact import load_bytes
from litmus.inspectors import default_inspectors
from litmus.model import EvidenceClass, EvidenceLabel, Severity
from litmus.pipeline import analyze
from litmus.signatures import (
    BUNDLED_RULES,
    ENGINES,
    RULESET_VERSION,
    SignatureEngineError,
    build_signature_inspectors,
)

PHP_SHELL = b"<?php system($_GET['c']); ?>"
CLAM_VERSION = "ClamAV 1.4.1/27470/Tue Dec  2 09:00:00 2026"

# --- contract -----------------------------------------------------------------


def test_public_constants() -> None:
    assert ENGINES == ("yara", "clamav")
    assert RULESET_VERSION
    assert BUNDLED_RULES.is_dir()
    assert sorted(p.name for p in BUNDLED_RULES.glob("*.yar"))


def test_unknown_engine() -> None:
    with pytest.raises(SignatureEngineError) as exc:
        build_signature_inspectors(["virustotal"])
    assert str(exc.value) == "unknown signature engine 'virustotal'; choose from yara, clamav"


def test_no_engines_builds_nothing() -> None:
    assert build_signature_inspectors([]) == []


def test_yara_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "yara", None)
    with pytest.raises(SignatureEngineError) as exc:
        build_signature_inspectors(["yara"])
    assert str(exc.value) == "yara-python is not installed: pip install 'litmus-cli[yara]'"


def test_clamscan_missing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(SignatureEngineError) as exc:
        build_signature_inspectors(["clamav"])
    assert str(exc.value) == (
        "clamscan was not found on PATH; install ClamAV and run freshclam yourself "
        "(litmus never downloads signatures)"
    )


# --- YARA ---------------------------------------------------------------------


def _yara() -> object:
    return pytest.importorskip("yara")


def _php_png() -> bytes:
    return build_png() + PHP_SHELL


def test_yara_finding_shape() -> None:
    yara = _yara()
    (insp,) = build_signature_inspectors(["yara"])
    assert insp.name == "yara"
    clean = load_bytes(b"hello", path=Path("a.txt"))
    assert insp.applies_to(clean)
    outcome = insp.inspect(load_bytes(_php_png(), path=Path("x.png")))
    assert outcome.ran
    assert outcome.reason == f"yara-python {yara.__version__}, litmus rules {RULESET_VERSION}"  # type: ignore[attr-defined]
    (f,) = outcome.findings
    assert f.detector == "yara"
    assert f.category == "signature_match"
    assert f.evidence_class is EvidenceClass.KNOWN_SIGNATURE
    assert f.label is EvidenceLabel.CONFIRMED
    assert f.severity is Severity.WARNING
    assert f.summary == "YARA rule litmus_php_in_image matched: PHP code inside an image file"
    assert f.removable_by == []
    assert f.details["rule"] == "litmus_php_in_image"
    assert f.details["tags"] == ["webshell", "image"]
    meta = f.details["meta"]
    assert isinstance(meta, dict)
    assert meta["severity"] == "high"
    assert str(meta["reference"]).startswith("https://")
    assert f.details["engine_version"] == outcome.reason
    assert f.details["ruleset"] == f"litmus {RULESET_VERSION}"
    assert f.locations and f.locations[0].offset == len(build_png())


def test_yara_clean_file_has_no_findings() -> None:
    _yara()
    (insp,) = build_signature_inspectors(["yara"])
    outcome = insp.inspect(load_bytes(build_png(), path=Path("x.png")))
    assert outcome.ran and outcome.findings == []


CUSTOM_RULE = (
    'rule custom_marker : test { meta: description = "custom" '
    'strings: $a = "MARKER-42" condition: $a }\n'
)
CUSTOM_RULE_2 = 'rule other_marker { strings: $a = "MARKER-43" condition: $a }\n'


def test_yara_custom_rules_file_adds_to_bundled(tmp_path: Path) -> None:
    _yara()
    rules = tmp_path / "mine.yar"
    rules.write_text(CUSTOM_RULE)
    (insp,) = build_signature_inspectors(["yara"], yara_rules=rules)
    assert insp.inspect(load_bytes(b"x")).reason.endswith(", custom rules: 1 file(s)")  # type: ignore[union-attr]
    out = insp.inspect(load_bytes(_php_png() + b"MARKER-42", path=Path("x.png")))
    by_rule = {f.details["rule"]: f for f in out.findings}
    assert set(by_rule) == {"litmus_php_in_image", "custom_marker"}
    assert by_rule["custom_marker"].summary == "YARA rule custom_marker matched: custom"
    assert by_rule["custom_marker"].details["ruleset"] == f"custom: {rules}"


def test_yara_custom_rules_directory(tmp_path: Path) -> None:
    _yara()
    (tmp_path / "a.yar").write_text(CUSTOM_RULE)
    (tmp_path / "b.yara").write_text(CUSTOM_RULE_2)
    (tmp_path / "notes.txt").write_text("not a rule {")
    (insp,) = build_signature_inspectors(["yara"], yara_rules=tmp_path)
    out = insp.inspect(load_bytes(b"MARKER-42 MARKER-43"))
    assert out.reason.endswith(", custom rules: 2 file(s)")  # type: ignore[union-attr]
    assert {f.details["rule"] for f in out.findings} == {"custom_marker", "other_marker"}
    no_desc = next(f for f in out.findings if f.details["rule"] == "other_marker")
    assert no_desc.summary == "YARA rule other_marker matched"


def test_yara_custom_rules_missing_or_empty(tmp_path: Path) -> None:
    _yara()
    with pytest.raises(SignatureEngineError, match="does not exist"):
        build_signature_inspectors(["yara"], yara_rules=tmp_path / "nope.yar")
    with pytest.raises(SignatureEngineError, match=r"no \.yar or \.yara files"):
        build_signature_inspectors(["yara"], yara_rules=tmp_path)


def test_yara_missing_bundled_rules_is_an_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _yara()
    import litmus.signatures as signatures

    empty = tmp_path / "rules"
    empty.mkdir()
    monkeypatch.setattr(signatures, "BUNDLED_RULES", empty)
    expected = f"bundled YARA rules not found in {empty}; reinstall litmus-cli"
    with pytest.raises(SignatureEngineError) as exc:
        build_signature_inspectors(["yara"])
    assert str(exc.value) == expected
    custom = tmp_path / "mine.yar"
    custom.write_text(CUSTOM_RULE)
    with pytest.raises(SignatureEngineError) as exc:
        build_signature_inspectors(["yara"], yara_rules=custom)
    assert str(exc.value) == expected


def test_yara_compile_error_names_file(tmp_path: Path) -> None:
    _yara()
    bad = tmp_path / "bad.yar"
    bad.write_text("rule bad {\n condition: $x\n}\n")
    with pytest.raises(SignatureEngineError) as exc:
        build_signature_inspectors(["yara"], yara_rules=bad)
    msg = str(exc.value)
    assert "bad.yar" in msg and 'undefined string "$x"' in msg


def test_yara_error_during_match_is_a_skip() -> None:
    yara = _yara()

    class Boom:
        def match(self, **_: object) -> object:
            raise yara.TimeoutError("internal error: 2")  # type: ignore[attr-defined]

    (insp,) = build_signature_inspectors(["yara"])
    insp._rules = Boom()  # type: ignore[attr-defined]
    out = insp.inspect(load_bytes(b"x"))
    assert not out.ran
    assert out.reason is not None and out.reason.startswith("yara: ")


def test_pipeline_integration_yara_raises_verdict() -> None:
    yara = _yara()
    art = load_bytes(_php_png(), path=Path("avatar.png"))
    report, _ = analyze(art, inspectors=default_inspectors() + build_signature_inspectors(["yara"]))
    assert report.security is not None
    assert report.security.threat_level == "high"
    expected = f"yara (yara-python {yara.__version__}, litmus rules {RULESET_VERSION})"  # type: ignore[attr-defined]
    assert expected in report.security.engines
    assert any(r.detector == "yara" for r in report.security.reasons)


# --- ClamAV (fake clamscan) ---------------------------------------------------

FAKE_CLAMSCAN = f"""#!{sys.executable}
import os, sys, time
if sys.argv[1:] == ["--version"]:
    if os.environ.get("FAKE_CLAM_MODE") == "noversion":
        sys.exit(2)
    print({CLAM_VERSION!r})
    sys.exit(0)
mode = os.environ.get("FAKE_CLAM_MODE", "clean")
if mode == "sleep":
    time.sleep(30)
data = sys.stdin.buffer.read()
with open(os.environ["FAKE_CLAM_LOG"], "w") as fh:
    fh.write(str(len(data)) + "|" + " ".join(sys.argv[1:]))
if mode == "clean":
    print("stdin: OK")
    sys.exit(0)
if mode == "found":
    print("stdin: Eicar-Test-Signature FOUND")
    print("stdin: Win.Test.EICAR_HDB-1 FOUND")
    sys.exit(1)
if mode == "limit":
    print("stdin: Heuristics.Limits.Exceeded.MaxFileSize FOUND")
    sys.exit(1)
if mode == "limit_plus_real":
    print("stdin: Heuristics.Limits.Exceeded.MaxScanSize FOUND")
    print("stdin: Eicar-Test-Signature FOUND")
    sys.exit(1)
if mode == "garbled":
    sys.exit(1)
print("LibClamAV Error: cli_loaddbdir(): No supported database files found", file=sys.stderr)
print("ERROR: Can't open file or directory", file=sys.stderr)
sys.exit(2)
"""


@pytest.fixture
def fake_clam(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    script = bindir / "clamscan"
    script.write_text(FAKE_CLAMSCAN)
    script.chmod(0o755)
    log = tmp_path / "clam.log"
    monkeypatch.setenv("PATH", str(bindir))
    monkeypatch.setenv("FAKE_CLAM_LOG", str(log))
    return log


def _clam(monkeypatch: pytest.MonkeyPatch, mode: str, timeout_s: float = 30.0) -> object:
    monkeypatch.setenv("FAKE_CLAM_MODE", mode)
    (insp,) = build_signature_inspectors(["clamav"], timeout_s=timeout_s)
    assert insp.name == "clamav"
    return insp


def test_clamav_clean(monkeypatch: pytest.MonkeyPatch, fake_clam: Path) -> None:
    insp = _clam(monkeypatch, "clean")
    data = _php_png()
    out = insp.inspect(load_bytes(data, path=Path("x.png")))  # type: ignore[attr-defined]
    assert out.ran and out.findings == [] and out.reason == CLAM_VERSION
    size, args = fake_clam.read_text().split("|")
    assert int(size) == len(data)  # the artifact bytes went in on stdin
    assert args == (
        "--no-summary --stdout --max-filesize=33M --max-scansize=33M --alert-exceeds-max -"
    )


def test_clamav_found(monkeypatch: pytest.MonkeyPatch, fake_clam: Path) -> None:
    insp = _clam(monkeypatch, "found")
    assert insp.applies_to(load_bytes(b"x"))  # type: ignore[attr-defined]
    out = insp.inspect(load_bytes(b"payload bytes"))  # type: ignore[attr-defined]
    assert out.ran and out.reason == CLAM_VERSION
    assert [f.details["signature"] for f in out.findings] == [
        "Eicar-Test-Signature",
        "Win.Test.EICAR_HDB-1",
    ]
    f = out.findings[1]
    assert f.detector == "clamav"
    assert f.category == "signature_match"
    assert f.evidence_class is EvidenceClass.KNOWN_SIGNATURE
    assert f.label is EvidenceLabel.CONFIRMED
    assert f.severity is Severity.WARNING
    assert f.summary == "ClamAV signature Win.Test.EICAR_HDB-1 matched"
    assert f.details["engine_version"] == CLAM_VERSION
    assert f.removable_by == []


def test_clamav_found_but_unparsed_is_still_reported(
    monkeypatch: pytest.MonkeyPatch, fake_clam: Path
) -> None:
    insp = _clam(monkeypatch, "garbled")
    out = insp.inspect(load_bytes(b"x"))  # type: ignore[attr-defined]
    assert out.ran
    (f,) = out.findings
    assert f.details["signature"] is None


def test_clamav_scan_limit_is_a_skip(monkeypatch: pytest.MonkeyPatch, fake_clam: Path) -> None:
    insp = _clam(monkeypatch, "limit")
    out = insp.inspect(load_bytes(b"x"))  # type: ignore[attr-defined]
    assert not out.ran
    assert out.findings == []
    assert out.reason == "clamav: scan limit exceeded; file not fully scanned"


def test_clamav_scan_limit_keeps_real_matches(
    monkeypatch: pytest.MonkeyPatch, fake_clam: Path
) -> None:
    insp = _clam(monkeypatch, "limit_plus_real")
    out = insp.inspect(load_bytes(b"x"))  # type: ignore[attr-defined]
    assert out.ran
    assert [f.details["signature"] for f in out.findings] == ["Eicar-Test-Signature"]
    assert out.reason == f"{CLAM_VERSION}; scan limit exceeded, file not fully scanned"


def test_clamav_error_is_a_skip(monkeypatch: pytest.MonkeyPatch, fake_clam: Path) -> None:
    insp = _clam(monkeypatch, "error")
    out = insp.inspect(load_bytes(b"x"))  # type: ignore[attr-defined]
    assert not out.ran
    assert out.reason == (
        "clamav: clamscan exited with code 2: "
        "LibClamAV Error: cli_loaddbdir(): No supported database files found"
    )


def test_clamav_timeout_is_a_skip(monkeypatch: pytest.MonkeyPatch, fake_clam: Path) -> None:
    insp = _clam(monkeypatch, "sleep", timeout_s=0.5)
    out = insp.inspect(load_bytes(b"x"))  # type: ignore[attr-defined]
    assert not out.ran
    assert out.reason == "clamav: clamscan timed out after 0.5 s"


def test_clamav_version_failure(monkeypatch: pytest.MonkeyPatch, fake_clam: Path) -> None:
    monkeypatch.setenv("FAKE_CLAM_MODE", "noversion")
    with pytest.raises(SignatureEngineError, match="clamscan --version failed"):
        build_signature_inspectors(["clamav"])


def test_pipeline_integration_clamav(monkeypatch: pytest.MonkeyPatch, fake_clam: Path) -> None:
    monkeypatch.setenv("FAKE_CLAM_MODE", "found")
    inspectors = default_inspectors() + build_signature_inspectors(["clamav"])
    report, _ = analyze(load_bytes(b"plain text\n", path=Path("a.txt")), inspectors=inspectors)
    assert report.security is not None
    assert report.security.threat_level == "high"
    assert f"clamav ({CLAM_VERSION})" in report.security.engines
