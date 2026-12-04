"""Upload-gate API: scan bytes or a file and get an allow/block verdict.

The verdict summarises structural threat indicators (and, if enabled, known
signature matches). It is never a statement that a file is safe: a verdict of
``none_found`` only means no listed indicator was found by the checks that ran
(see :data:`litmus.security.NOT_PROOF_OF_SAFETY`).

Errors are not verdicts. :func:`scan_upload` and :func:`scan_path` raise
:class:`litmus.artifact.ArtifactError` for input that cannot be scanned (for
example above the 32 MiB limit), and the signature module raises
``SignatureEngineError`` when an engine cannot be loaded. Callers should treat
any exception as *blocked* (fail closed).

Example, inside a web upload handler (framework-agnostic)::

    from litmus import Scanner, ThreatLevel

    SCANNER = Scanner()  # build once; reuse for every request

    def handle_upload(request):
        upload = request.files["file"]
        try:
            verdict = SCANNER.scan_upload(upload.read(), upload.filename)
        except Exception:
            return "upload rejected", 400  # fail closed
        if not verdict.allowed:
            return f"upload rejected: {verdict.threat_level.value}", 400
        ...  # store the file; verdict.note explains what was not checked

Everything runs in memory: :meth:`Scanner.scan_upload` writes nothing to disk.
"""

from __future__ import annotations

from collections.abc import Collection, Sequence
from dataclasses import dataclass
from pathlib import Path

from .artifact import MAX_DEFAULT_BYTES, Artifact, ArtifactError, load_bytes, load_path
from .inspectors import Inspector, default_inspectors
from .model import Report, SecurityReason, ThreatLevel
from .pipeline import analyze
from .security import assess, at_least


@dataclass(frozen=True)
class UploadVerdict:
    """The outcome of one scan.

    ``allowed`` is True only when the scan is ``complete`` and the threat level
    is below ``block_at``. A scan is incomplete (fail closed) when a requested
    signature engine did not run on this file or any inspector crashed.
    """

    allowed: bool
    threat_level: ThreatLevel
    reasons: tuple[SecurityReason, ...]
    engines: tuple[str, ...]
    #: Always the "not proof of safety" wording; show it next to any allow.
    note: str
    report: Report
    complete: bool
    incomplete_reasons: tuple[str, ...]


def incomplete_reasons(report: Report, requested: Collection[str]) -> tuple[str, ...]:
    """Why a scan did not check everything it should have; empty when complete.

    Counts a crashed inspector (``InspectorStatus.error``) and a requested
    signature engine that did not run on this file. A normal skip ("not
    applicable") of an inspector nobody asked for does not count.
    """
    reasons: list[str] = []
    for status in report.inspection.inspectors:
        if status.error:
            reasons.append(f"inspector {status.name} crashed: {status.reason}")
        elif status.name in requested and not status.ran:
            reasons.append(f"signature engine {status.name} did not run: {status.reason}")
    return tuple(reasons)


def normalize_engines(values: Sequence[str]) -> tuple[str, ...]:
    """Split comma-separated engine names, drop blanks and duplicates, keep order."""
    names: list[str] = []
    for value in values:
        for part in value.split(","):
            name = part.strip()
            if name and name not in names:
                names.append(name)
    return tuple(names)


def _signature_inspectors(names: tuple[str, ...], yara_rules: Path | None) -> list[Inspector]:
    """Build the signature-engine inspectors. The single seam tests replace."""
    if not names and yara_rules is None:
        return []
    from .signatures import SignatureEngineError, build_signature_inspectors

    if yara_rules is not None and "yara" not in names:
        raise SignatureEngineError("custom YARA rules need the 'yara' signature engine enabled")
    return build_signature_inspectors(names, yara_rules=yara_rules)


class Scanner:
    """Holds the inspectors (including compiled signature rules) for many scans.

    Build one and reuse it: constructing a scanner with signature engines loads
    and compiles their rules, which is the expensive part.
    """

    def __init__(self, *, signatures: Sequence[str] = (), yara_rules: Path | None = None) -> None:
        engines = normalize_engines(signatures)
        self.requested_engines = frozenset(engines)
        self._inspectors = default_inspectors() + _signature_inspectors(engines, yara_rules)

    @property
    def inspectors(self) -> list[Inspector]:
        return list(self._inspectors)

    def scan_artifact(
        self, artifact: Artifact, *, block_at: ThreatLevel = ThreatLevel.SUSPICIOUS
    ) -> UploadVerdict:
        report, _ = analyze(artifact, inspectors=self._inspectors)
        security = report.security if report.security is not None else assess(report)
        gaps = incomplete_reasons(report, self.requested_engines)
        return UploadVerdict(
            allowed=not gaps and not at_least(security.threat_level, block_at),
            threat_level=security.threat_level,
            reasons=tuple(security.reasons),
            engines=tuple(security.engines),
            note=security.note,
            report=report,
            complete=not gaps,
            incomplete_reasons=gaps,
        )

    def scan_upload(
        self,
        data: bytes,
        filename: str | None = None,
        *,
        block_at: ThreatLevel = ThreatLevel.SUSPICIOUS,
    ) -> UploadVerdict:
        """Scan bytes in memory. ``filename`` only informs type routing and the report.

        Raises :class:`ArtifactError` above the 32 MiB limit; treat it as blocked.
        """
        if len(data) > MAX_DEFAULT_BYTES:
            raise ArtifactError(
                f"{filename or '<upload>'} is {len(data)} bytes, "
                f"above the {MAX_DEFAULT_BYTES} byte limit"
            )
        artifact = load_bytes(data, path=Path(filename) if filename else None)
        return self.scan_artifact(artifact, block_at=block_at)

    def scan_path(
        self, path: Path | str, *, block_at: ThreatLevel = ThreatLevel.SUSPICIOUS
    ) -> UploadVerdict:
        """Read and scan one file. Raises :class:`ArtifactError` if it cannot be read."""
        return self.scan_artifact(load_path(Path(path)), block_at=block_at)


def scan_upload(
    data: bytes,
    filename: str | None = None,
    *,
    block_at: ThreatLevel = ThreatLevel.SUSPICIOUS,
    signatures: Sequence[str] = (),
    yara_rules: Path | None = None,
) -> UploadVerdict:
    """One-off :meth:`Scanner.scan_upload`. Builds the inspectors on every call;
    reuse a :class:`Scanner` when scanning many uploads."""
    scanner = Scanner(signatures=signatures, yara_rules=yara_rules)
    return scanner.scan_upload(data, filename, block_at=block_at)


def scan_path(
    path: Path | str,
    *,
    block_at: ThreatLevel = ThreatLevel.SUSPICIOUS,
    signatures: Sequence[str] = (),
    yara_rules: Path | None = None,
) -> UploadVerdict:
    """One-off :meth:`Scanner.scan_path`. Reuse a :class:`Scanner` for many files."""
    scanner = Scanner(signatures=signatures, yara_rules=yara_rules)
    return scanner.scan_path(path, block_at=block_at)


def verdict_json(verdict: UploadVerdict, path: str | None) -> dict[str, object]:
    """The compact JSON shape shared by ``litmus guard`` and ``litmus watch --json``."""
    return {
        "path": path,
        "allowed": verdict.allowed,
        "threat_level": verdict.threat_level.value,
        "reasons": [
            {
                "level": r.level.value,
                "detector": r.detector,
                "category": r.category,
                "summary": r.summary,
            }
            for r in verdict.reasons
        ],
        "engines": list(verdict.engines),
        "note": verdict.note,
    }


__all__ = [
    "Scanner",
    "UploadVerdict",
    "incomplete_reasons",
    "normalize_engines",
    "scan_path",
    "scan_upload",
]
