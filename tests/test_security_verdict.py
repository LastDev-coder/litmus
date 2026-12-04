"""The per-file security verdict (threat_level) and its rules."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import build_jpeg, build_png
from litmus import analyze, load_bytes
from litmus.model import (
    REPORT_SCHEMA_VERSION,
    EvidenceClass,
    Finding,
    InspectionReport,
    InspectorStatus,
    Report,
    Severity,
    ThreatLevel,
)
from litmus.security import NOT_PROOF_OF_SAFETY, assess


def _report(*findings: Finding, statuses: list[InspectorStatus] | None = None) -> Report:
    art = load_bytes(b"x", path=Path("a.bin"))
    insp = InspectionReport(findings=list(findings), inspectors=statuses or [])
    return Report(artifact=art.ref, inspection=insp)


def _f(
    detector: str, category: str, severity: Severity = Severity.WARNING, **kw: object
) -> Finding:
    ev = kw.pop("evidence_class", EvidenceClass.EMBEDDED_METADATA)
    return Finding(
        detector=detector,
        category=category,
        evidence_class=ev,  # type: ignore[arg-type]
        severity=severity,
        summary=f"{category} summary",
        details=kw.pop("details", {}),  # type: ignore[arg-type]
    )


def test_schema_version_is_bumped_for_the_additive_security_field() -> None:
    assert REPORT_SCHEMA_VERSION == "1.1"


def test_no_threat_findings_is_none_found_with_honest_note() -> None:
    s = assess(_report(_f("file_metadata", "png_metadata", Severity.INFO)))
    assert s.threat_level is ThreatLevel.NONE_FOUND
    assert s.reasons == []
    assert s.note == NOT_PROOF_OF_SAFETY
    assert "not proof" in s.note
    assert s.engines == ["structural"]


@pytest.mark.parametrize(
    ("finding", "level"),
    [
        (_f("image_threats", "embedded_file_signature"), ThreatLevel.HIGH),
        (_f("image_threats", "svg_active_content"), ThreatLevel.HIGH),
        (_f("image_threats", "type_mismatch", Severity.WARNING), ThreatLevel.HIGH),
        (
            _f("image_threats", "svg_xml_entities", details={"risk": "expansion_or_external"}),
            ThreatLevel.HIGH,
        ),
        (
            _f("yara", "signature_match", evidence_class=EvidenceClass.KNOWN_SIGNATURE),
            ThreatLevel.HIGH,
        ),
        (_f("image_threats", "trailing_data", Severity.WARNING), ThreatLevel.SUSPICIOUS),
        (_f("image_threats", "decompression_bomb_risk"), ThreatLevel.SUSPICIOUS),
        (_f("image_threats", "malformed_container", Severity.INFO), ThreatLevel.SUSPICIOUS),
        (_f("file_metadata", "malformed_container", Severity.INFO), ThreatLevel.SUSPICIOUS),
        (_f("image_threats", "corrupt_chunk", Severity.NOTICE), ThreatLevel.SUSPICIOUS),
        (_f("image_threats", "scan_limited", Severity.INFO), ThreatLevel.SUSPICIOUS),
        (_f("unicode", "unicode_tag_char"), ThreatLevel.SUSPICIOUS),
        (_f("unicode", "bidi_control", Severity.WARNING), ThreatLevel.SUSPICIOUS),
    ],
)
def test_threat_rules(finding: Finding, level: ThreatLevel) -> None:
    s = assess(_report(finding))
    assert s.threat_level is level
    assert [(r.detector, r.category) for r in s.reasons] == [(finding.detector, finding.category)]


@pytest.mark.parametrize(
    "finding",
    [
        _f("image_threats", "trailing_data", Severity.NOTICE),  # padding / SEFT / MPF
        _f("image_threats", "type_mismatch", Severity.NOTICE),  # another image type
        _f("image_threats", "svg_xml_entities", Severity.NOTICE, details={"risk": "simple"}),
        _f("image_threats", "svg_foreign_object", Severity.NOTICE),
        _f("image_threats", "svg_external_reference", Severity.NOTICE),
        _f("unicode", "bidi_control", Severity.NOTICE),
        _f("unicode", "zero_width"),
        _f("file_metadata", "photo_location"),
    ],
)
def test_non_threat_findings_do_not_raise_the_level(finding: Finding) -> None:
    assert assess(_report(finding)).threat_level is ThreatLevel.NONE_FOUND


def test_highest_level_wins_and_reasons_keep_order() -> None:
    s = assess(
        _report(
            _f("image_threats", "trailing_data", Severity.WARNING),
            _f("image_threats", "embedded_file_signature"),
        )
    )
    assert s.threat_level is ThreatLevel.HIGH
    assert [r.category for r in s.reasons] == ["trailing_data", "embedded_file_signature"]
    assert [r.level for r in s.reasons] == [ThreatLevel.SUSPICIOUS, ThreatLevel.HIGH]


def test_signature_engines_that_ran_are_listed_with_version() -> None:
    statuses = [
        InspectorStatus(name="unicode", ran=True),
        InspectorStatus(name="yara", ran=True, reason="yara 4.5.1, litmus rules 2026.12"),
        InspectorStatus(name="clamav", ran=False, reason="not applicable"),
    ]
    s = assess(_report(statuses=statuses))
    assert s.engines == ["structural", "yara (yara 4.5.1, litmus rules 2026.12)"]


def test_analyze_attaches_the_verdict_and_it_serialises() -> None:
    payload = b"<?php system($_GET['c']); ?>"
    report, _ = analyze(load_bytes(build_jpeg() + payload, path=Path("x.jpg")))
    assert report.security is not None
    assert report.security.threat_level is ThreatLevel.HIGH
    clean, _ = analyze(load_bytes(build_png(), path=Path("x.png")))
    assert clean.security is not None
    assert clean.security.threat_level is ThreatLevel.NONE_FOUND
    dumped = json.loads(report.model_dump_json())
    assert dumped["security"]["threat_level"] == "high"
    assert Report.model_validate(dumped).security == report.security


def test_old_reports_without_security_still_load() -> None:
    report, _ = analyze(load_bytes(b"hi\n", path=Path("a.txt")))
    data = json.loads(report.model_dump_json())
    data.pop("security")
    data["schema_version"] = "1.0"
    assert Report.model_validate(data).security is None


def test_crashing_inspector_is_marked_as_error_not_skip() -> None:
    from litmus.inspectors import default_inspectors
    from litmus.inspectors.base import InspectorOutcome

    class Boom:
        name = "boom"

        def applies_to(self, artifact: object) -> bool:
            return True

        def inspect(self, artifact: object) -> InspectorOutcome:
            raise RuntimeError("parser exploded")

    report, _ = analyze(
        load_bytes(build_png(), path=Path("x.png")), inspectors=[*default_inspectors(), Boom()]
    )
    status = {s.name: s for s in report.inspection.inspectors}
    assert status["boom"].error is True
    assert status["boom"].ran is False
    assert not any(s.error for n, s in status.items() if n != "boom")
