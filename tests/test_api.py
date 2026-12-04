from __future__ import annotations

import builtins
import os
import tempfile
from pathlib import Path
from typing import Any

import pytest

import litmus
from conftest import build_jpeg, build_png
from litmus import Scanner, ThreatLevel, UploadVerdict, scan_path, scan_upload
from litmus import api as api_mod
from litmus.artifact import MAX_DEFAULT_BYTES, ArtifactError
from litmus.inspectors import InspectorOutcome
from litmus.model import EvidenceClass, Finding, Severity
from litmus.security import NOT_PROOF_OF_SAFETY

PHP = b"<?php system($_GET['c']); ?>"
HIGH_JPEG = build_jpeg() + PHP
SUSPICIOUS_JPEG = build_jpeg() + b"ABCD"
CLEAN_PNG = build_png()


def test_exports() -> None:
    for name in ("scan_upload", "scan_path", "Scanner", "UploadVerdict", "ThreatLevel"):
        assert name in litmus.__all__


@pytest.mark.parametrize(
    ("data", "name", "level", "allowed_at_suspicious", "allowed_at_high"),
    [
        (HIGH_JPEG, "a.jpg", ThreatLevel.HIGH, False, False),
        (SUSPICIOUS_JPEG, "b.jpg", ThreatLevel.SUSPICIOUS, False, True),
        (CLEAN_PNG, "c.png", ThreatLevel.NONE_FOUND, True, True),
    ],
)
def test_scan_upload_thresholds(
    data: bytes, name: str, level: ThreatLevel, allowed_at_suspicious: bool, allowed_at_high: bool
) -> None:
    default = scan_upload(data, name)
    assert isinstance(default, UploadVerdict)
    assert default.threat_level is level
    assert default.allowed is allowed_at_suspicious  # default block_at is suspicious
    assert scan_upload(data, name, block_at=ThreatLevel.HIGH).allowed is allowed_at_high
    assert scan_upload(data, name, block_at=ThreatLevel.SUSPICIOUS).allowed is (
        allowed_at_suspicious
    )
    assert default.note == NOT_PROOF_OF_SAFETY
    assert default.engines == ("structural",)
    assert default.report.artifact.path == name
    assert (len(default.reasons) > 0) is (level is not ThreatLevel.NONE_FOUND)


def test_high_reasons_name_the_payload() -> None:
    verdict = scan_upload(HIGH_JPEG, "a.jpg")
    cats = {r.category for r in verdict.reasons}
    assert "embedded_file_signature" in cats
    assert any("php" in r.summary for r in verdict.reasons)


def test_scan_path_matches_scan_upload(tmp_path: Path) -> None:
    path = tmp_path / "a.jpg"
    path.write_bytes(HIGH_JPEG)
    by_path = scan_path(path)
    assert by_path.threat_level is ThreatLevel.HIGH and not by_path.allowed
    assert scan_path(str(path), block_at=ThreatLevel.HIGH).allowed is False
    assert by_path.report.artifact.path == str(path)


def test_scan_path_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(ArtifactError):
        scan_path(tmp_path / "nope.jpg")


def test_scan_upload_over_limit_raises() -> None:
    with pytest.raises(ArtifactError, match="limit"):
        scan_upload(b"\x00" * (MAX_DEFAULT_BYTES + 1), "big.bin")


def test_scan_upload_without_filename() -> None:
    verdict = scan_upload(HIGH_JPEG)
    assert verdict.report.artifact.path is None
    assert verdict.threat_level is ThreatLevel.HIGH  # routed by signature, not suffix


def test_scan_upload_writes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    writes: list[str] = []
    real_open = builtins.open
    real_os_open = os.open

    def guarded_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if any(c in mode for c in "wax+"):
            writes.append(f"open({file!r}, {mode!r})")
        return real_open(file, mode, *args, **kwargs)

    def guarded_os_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT):
            writes.append(f"os.open({path!r})")
        return real_os_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", guarded_open)
    monkeypatch.setattr(os, "open", guarded_os_open)
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.chdir(tmp_path)

    scanner = Scanner()
    for data, name in ((HIGH_JPEG, "a.jpg"), (SUSPICIOUS_JPEG, "b.jpg"), (CLEAN_PNG, "c.png")):
        scanner.scan_upload(data, name)
    scan_upload(HIGH_JPEG, "../../evil.php.jpg")

    assert writes == []
    assert list(tmp_path.iterdir()) == []


class _FakeSignatureInspector:
    name = "yara"

    def applies_to(self, artifact: object) -> bool:
        return True

    def inspect(self, artifact: object) -> InspectorOutcome:
        return InspectorOutcome(
            findings=[
                Finding(
                    detector="yara",
                    category="rule_match",
                    evidence_class=EvidenceClass.KNOWN_SIGNATURE,
                    severity=Severity.WARNING,
                    summary="matched rule Test_Rule",
                )
            ],
            reason="fake 1.0",
        )


def test_scanner_builds_signature_inspectors_once(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[tuple[str, ...], Path | None]] = []

    def fake(names: tuple[str, ...], yara_rules: Path | None) -> list[Any]:
        calls.append((names, yara_rules))
        return [_FakeSignatureInspector()]

    monkeypatch.setattr(api_mod, "_signature_inspectors", fake)
    scanner = Scanner(signatures=["yara,clamav", "yara"], yara_rules=Path("rules.yar"))
    a = scanner.scan_upload(CLEAN_PNG, "c.png")
    b = scanner.scan_upload(CLEAN_PNG, "d.png")
    assert calls == [(("yara", "clamav"), Path("rules.yar"))]
    assert a.threat_level is ThreatLevel.HIGH and not a.allowed
    assert b.engines == ("structural", "yara (fake 1.0)")


def test_module_function_builds_per_call(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, ...]] = []

    def fake(names: tuple[str, ...], yara_rules: Path | None) -> list[Any]:
        calls.append(names)
        return []

    monkeypatch.setattr(api_mod, "_signature_inspectors", fake)
    scan_upload(CLEAN_PNG, "c.png", signatures=["clamav"])
    scan_upload(CLEAN_PNG, "c.png", signatures=["clamav"])
    assert calls == [("clamav",), ("clamav",)]


def test_unknown_engine_is_rejected() -> None:
    from litmus.signatures import SignatureEngineError

    with pytest.raises(SignatureEngineError, match="unknown signature engine"):
        Scanner(signatures=["banana"])


def test_yara_rules_without_yara_is_rejected(tmp_path: Path) -> None:
    from litmus.signatures import SignatureEngineError

    with pytest.raises(SignatureEngineError, match="yara"):
        Scanner(yara_rules=tmp_path / "rules.yar")


class _SkippedEngine:
    name = "clamav"

    def applies_to(self, artifact: object) -> bool:
        return True

    def inspect(self, artifact: object) -> InspectorOutcome:
        return InspectorOutcome.skipped("clamav: clamscan exited with code 2: cannot open")


class _CrashingInspector:
    name = "unicode"

    def applies_to(self, artifact: object) -> bool:
        return True

    def inspect(self, artifact: object) -> InspectorOutcome:
        raise RuntimeError("parser exploded")


def test_complete_by_default() -> None:
    verdict = scan_upload(CLEAN_PNG, "c.png")
    assert verdict.complete is True
    assert verdict.incomplete_reasons == ()


def test_requested_engine_that_did_not_run_is_incomplete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(api_mod, "_signature_inspectors", lambda names, rules: [_SkippedEngine()])
    scanner = Scanner(signatures=["clamav"])
    for block_at in (ThreatLevel.SUSPICIOUS, ThreatLevel.HIGH):
        verdict = scanner.scan_upload(CLEAN_PNG, "c.png", block_at=block_at)
        assert verdict.threat_level is ThreatLevel.NONE_FOUND
        assert verdict.complete is False
        assert verdict.allowed is False  # fail closed
        assert len(verdict.incomplete_reasons) == 1
        assert "clamav" in verdict.incomplete_reasons[0]
        assert "exited with code 2" in verdict.incomplete_reasons[0]


def test_crashed_inspector_is_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api_mod, "default_inspectors", lambda: [_CrashingInspector()])
    verdict = Scanner().scan_upload(CLEAN_PNG, "c.png", block_at=ThreatLevel.HIGH)
    assert verdict.complete is False and verdict.allowed is False
    assert verdict.incomplete_reasons == (
        "inspector unicode crashed: RuntimeError: parser exploded",
    )


def test_unrequested_skips_do_not_make_a_scan_incomplete() -> None:
    # Many default inspectors are "not applicable" to a PNG; that is a normal skip.
    verdict = scan_upload(CLEAN_PNG, "c.png")
    assert any(not s.ran for s in verdict.report.inspection.inspectors)
    assert verdict.complete is True and verdict.allowed is True
