"""Per-artifact security verdict: which findings indicate a possible threat.

The verdict is a summary of *other* findings; it detects nothing by itself.
Rules are explicit and closed: a finding raises the threat level only if it is
listed here. Everything else (privacy metadata, padding, diagram markup) is
reported elsewhere but does not make a file "suspicious".

``none_found`` means no listed indicator was found by the checks that ran. It is
never a statement that the file is safe.
"""

from __future__ import annotations

from collections.abc import Callable

from .model import (
    EvidenceClass,
    Finding,
    Report,
    SecurityReason,
    SecuritySummary,
    Severity,
    ThreatLevel,
)

NOT_PROOF_OF_SAFETY = (
    "No threat indicators found is not proof that a file is safe. litmus checks file "
    "structure and, if enabled, known signatures; it cannot detect every malicious file."
)

#: Inspector names whose successful run counts as a signature engine.
SIGNATURE_ENGINES = frozenset({"yara", "clamav"})

_Rule = Callable[[Finding], bool]


def _always(_: Finding) -> bool:
    return True


def _warning(f: Finding) -> bool:
    return f.severity is Severity.WARNING


def _risky_entities(f: Finding) -> bool:
    return f.details.get("risk") == "expansion_or_external"


#: (detector, category) -> (rule that must hold, level it implies).
_RULES: dict[tuple[str, str], tuple[_Rule, ThreatLevel]] = {
    ("image_threats", "embedded_file_signature"): (_always, ThreatLevel.HIGH),
    ("image_threats", "svg_active_content"): (_always, ThreatLevel.HIGH),
    ("image_threats", "type_mismatch"): (_warning, ThreatLevel.HIGH),
    ("image_threats", "svg_xml_entities"): (_risky_entities, ThreatLevel.HIGH),
    ("image_threats", "trailing_data"): (_warning, ThreatLevel.SUSPICIOUS),
    ("image_threats", "decompression_bomb_risk"): (_always, ThreatLevel.SUSPICIOUS),
    ("image_threats", "malformed_container"): (_always, ThreatLevel.SUSPICIOUS),
    ("image_threats", "corrupt_chunk"): (_always, ThreatLevel.SUSPICIOUS),
    ("image_threats", "scan_limited"): (_always, ThreatLevel.SUSPICIOUS),
    ("file_metadata", "malformed_container"): (_always, ThreatLevel.SUSPICIOUS),
    ("unicode", "unicode_tag_char"): (_always, ThreatLevel.SUSPICIOUS),
    # Bidi controls are WARNING only in source code ("Trojan Source").
    ("unicode", "bidi_control"): (_warning, ThreatLevel.SUSPICIOUS),
}

_ORDER = {ThreatLevel.NONE_FOUND: 0, ThreatLevel.SUSPICIOUS: 1, ThreatLevel.HIGH: 2}


def level_of(finding: Finding) -> ThreatLevel | None:
    """The threat level a single finding implies, or ``None`` if it is not a threat."""
    if finding.evidence_class is EvidenceClass.KNOWN_SIGNATURE:
        return ThreatLevel.HIGH
    rule = _RULES.get((finding.detector, finding.category))
    if rule is None or not rule[0](finding):
        return None
    return rule[1]


def at_least(level: ThreatLevel, threshold: ThreatLevel) -> bool:
    """True when ``level`` is at or above ``threshold``."""
    return _ORDER[level] >= _ORDER[threshold]


def assess(report: Report) -> SecuritySummary:
    """Summarise the threat indicators in ``report``. Pure; reads only the report."""
    reasons: list[SecurityReason] = []
    worst = ThreatLevel.NONE_FOUND
    for f in report.inspection.findings:
        level = level_of(f)
        if level is None:
            continue
        reasons.append(
            SecurityReason(
                detector=f.detector,
                category=f.category,
                severity=f.severity,
                level=level,
                summary=f.summary,
            )
        )
        if _ORDER[level] > _ORDER[worst]:
            worst = level

    engines = ["structural"]
    for status in report.inspection.inspectors:
        if status.name in SIGNATURE_ENGINES and status.ran:
            engines.append(f"{status.name} ({status.reason})" if status.reason else status.name)

    return SecuritySummary(
        threat_level=worst, reasons=reasons, engines=engines, note=NOT_PROOF_OF_SAFETY
    )
