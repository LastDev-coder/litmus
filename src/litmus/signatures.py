"""Optional known-signature engines: YARA (via yara-python) and ClamAV (via clamscan).

Both are opt-in and never part of ``default_inspectors()``. litmus never
downloads anything: YARA uses the small rule set bundled in ``litmus/rules``
plus any rules the user points at, and ClamAV uses whatever signature database
the user's own ``clamscan`` installation has (kept fresh by the user's
``freshclam``, never by litmus).

A match is reported as ``KNOWN_SIGNATURE`` evidence: the bytes are confirmed to
match a published pattern. What the match means (intent, harm) is not
confirmed. No match is not proof that a file is safe.
"""

from __future__ import annotations

import math
import re
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .artifact import Artifact
from .excerpt import quote_block
from .inspectors.base import Inspector, InspectorOutcome
from .model import EvidenceClass, EvidenceLabel, Finding, Location, Severity

ENGINES: tuple[str, ...] = ("yara", "clamav")
#: Version of the bundled rule set; also recorded in the rules file header.
RULESET_VERSION: str = "2026.12.1"
BUNDLED_RULES: Path = Path(__file__).parent / "rules"

_RULE_SUFFIXES = (".yar", ".yara")
_MAX_LOCATIONS = 10
_CLAM_FOUND = re.compile(r"^stdin: (.+) FOUND$")
# Above litmus's 32 MiB artifact cap, so clamscan never skips a file litmus loads
# (older clamscan defaults stop at 25 MB and still exit 0). With
# --alert-exceeds-max, a limit hit is reported as Heuristics.Limits.Exceeded*.
_CLAM_ARGS = ("--no-summary", "--stdout", "--max-filesize=33M", "--max-scansize=33M")
_CLAM_ALERT_LIMITS = "--alert-exceeds-max"
_CLAM_LIMIT_PREFIX = "Heuristics.Limits.Exceeded"


class SignatureEngineError(Exception):
    """A signature engine cannot be set up. The message is shown to the user."""


def _rule_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    if path.is_dir():
        files = sorted(p for p in path.iterdir() if p.is_file() and p.suffix in _RULE_SUFFIXES)
        if not files:
            raise SignatureEngineError(f"no .yar or .yara files in {path}")
        return files
    raise SignatureEngineError(f"YARA rules path {path} does not exist")


def _signature_finding(
    detector: str, summary: str, details: dict[str, object], locations: list[Location]
) -> Finding:
    return Finding(
        detector=detector,
        category="signature_match",
        evidence_class=EvidenceClass.KNOWN_SIGNATURE,
        severity=Severity.WARNING,
        summary=summary,
        label=EvidenceLabel.CONFIRMED,
        locations=locations,
        details=details,
        removable_by=[],
    )


class YaraInspector:
    name = "yara"

    def __init__(
        self, rules: Any, rulesets: dict[str, str], version: str, timeout_s: float
    ) -> None:
        self._rules = rules
        self._rulesets = rulesets  # yara namespace -> human label
        self._version = version
        self._timeout = max(1, math.ceil(timeout_s))

    def applies_to(self, artifact: Artifact) -> bool:
        return True

    def inspect(self, artifact: Artifact) -> InspectorOutcome:
        import yara

        try:
            matches = self._rules.match(data=artifact.data, timeout=self._timeout)
        except yara.Error as exc:
            return InspectorOutcome.skipped(f"yara: {exc}")
        findings = [self._finding(m, artifact.data) for m in matches]
        return InspectorOutcome(findings=findings, reason=self._version)

    def _finding(self, match: Any, data: bytes) -> Finding:
        meta = dict(match.meta)
        description = meta.get("description")
        summary = f"YARA rule {match.rule} matched"
        if description:
            summary += f": {description}"
        locations = [
            Location(offset=inst.offset, length=inst.matched_length)
            for s in match.strings
            for inst in s.instances
        ]
        locations.sort(key=lambda loc: loc.offset)
        details: dict[str, object] = {
            "rule": match.rule,
            "tags": list(match.tags),
            "meta": meta,
            "engine_version": self._version,
            "ruleset": self._rulesets.get(match.namespace, match.namespace),
        }
        # Quote the text around the match (past the file header, where rules
        # check the image signature), so a report can show what matched.
        body = [loc for loc in locations if loc.offset >= 16] or locations
        if body:
            quote = quote_block(data, body[0].offset, backwards=True)
            if quote.text:
                details["excerpt"] = quote.text
                if quote.more:
                    details["excerpt_more"] = quote.more
        return _signature_finding(self.name, summary, details, locations[:_MAX_LOCATIONS])


class ClamAvInspector:
    name = "clamav"

    def __init__(self, executable: str, version: str, timeout_s: float) -> None:
        self._exe = executable
        self._version = version
        self._timeout_s = timeout_s

    def applies_to(self, artifact: Artifact) -> bool:
        return True

    def inspect(self, artifact: Artifact) -> InspectorOutcome:
        # The bytes go in on stdin: the artifact is never written to disk.
        try:
            proc = subprocess.run(
                [self._exe, *_CLAM_ARGS, _CLAM_ALERT_LIMITS, "-"],
                input=artifact.data,
                capture_output=True,
                timeout=self._timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return InspectorOutcome.skipped(
                f"clamav: clamscan timed out after {self._timeout_s:g} s"
            )
        except OSError as exc:
            return InspectorOutcome.skipped(f"clamav: {exc}")

        if proc.returncode == 0:
            return InspectorOutcome(findings=[], reason=self._version)
        if proc.returncode != 1:
            stderr = proc.stderr.decode("utf-8", "replace").strip().splitlines()
            first = stderr[0] if stderr else "no error message"
            return InspectorOutcome.skipped(
                f"clamav: clamscan exited with code {proc.returncode}: {first}"
            )

        names = [
            m.group(1)
            for line in proc.stdout.decode("utf-8", "replace").splitlines()
            if (m := _CLAM_FOUND.match(line.strip()))
        ]
        limited = any(n.startswith(_CLAM_LIMIT_PREFIX) for n in names)
        names = [n for n in names if not n.startswith(_CLAM_LIMIT_PREFIX)]
        if limited and not names:
            # Fail closed: an incompletely scanned file is "not run", never "clean".
            return InspectorOutcome.skipped("clamav: scan limit exceeded; file not fully scanned")
        reason = self._version
        if limited:
            reason += "; scan limit exceeded, file not fully scanned"
        if not names:
            # Exit code 1 means "found"; do not let an unreadable report hide it.
            return InspectorOutcome(
                findings=[
                    _signature_finding(
                        self.name,
                        "ClamAV reported a match, but the signature name could not be read",
                        {"signature": None, "engine_version": self._version},
                        [],
                    )
                ],
                reason=self._version,
            )
        findings = [
            _signature_finding(
                self.name,
                f"ClamAV signature {name} matched",
                {"signature": name, "engine_version": self._version},
                [],
            )
            for name in names
        ]
        return InspectorOutcome(findings=findings, reason=reason)


def _build_yara(yara_rules: Path | None, timeout_s: float) -> YaraInspector:
    try:
        import yara
    except ImportError:
        raise SignatureEngineError(
            "yara-python is not installed: pip install 'litmus-cli[yara]'"
        ) from None

    filepaths: dict[str, str] = {}
    rulesets: dict[str, str] = {}
    bundled = sorted(BUNDLED_RULES.glob("*.yar"))
    if not bundled:
        raise SignatureEngineError(
            f"bundled YARA rules not found in {BUNDLED_RULES}; reinstall litmus-cli"
        )
    for path in bundled:
        ns = f"litmus_{path.stem}"
        filepaths[ns] = str(path)
        rulesets[ns] = f"litmus {RULESET_VERSION}"
    custom = _rule_files(yara_rules) if yara_rules is not None else []
    for i, path in enumerate(custom):
        ns = f"custom_{i}"
        filepaths[ns] = str(path)
        rulesets[ns] = f"custom: {path}"

    try:
        rules = yara.compile(filepaths=filepaths)
    except yara.Error as exc:
        raise SignatureEngineError(f"YARA rules failed to compile: {exc}") from None

    version = f"yara-python {yara.__version__}, litmus rules {RULESET_VERSION}"
    if custom:
        version += f", custom rules: {len(custom)} file(s)"
    return YaraInspector(rules, rulesets, version, timeout_s)


def _build_clamav(timeout_s: float) -> ClamAvInspector:
    exe = shutil.which("clamscan")
    if exe is None:
        raise SignatureEngineError(
            "clamscan was not found on PATH; install ClamAV and run freshclam yourself "
            "(litmus never downloads signatures)"
        )
    try:
        proc = subprocess.run(
            [exe, "--version"], capture_output=True, timeout=timeout_s, check=False
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise SignatureEngineError(f"clamscan --version failed: {exc}") from None
    lines = proc.stdout.decode("utf-8", "replace").strip().splitlines()
    if proc.returncode != 0 or not lines:
        raise SignatureEngineError(f"clamscan --version failed with exit code {proc.returncode}")
    return ClamAvInspector(exe, lines[0].strip(), timeout_s)


def build_signature_inspectors(
    names: Sequence[str], *, yara_rules: Path | None = None, timeout_s: float = 60.0
) -> list[Inspector]:
    """Build the requested signature inspectors, failing early with a user-facing error."""
    for name in names:
        if name not in ENGINES:
            raise SignatureEngineError(
                f"unknown signature engine '{name}'; choose from {', '.join(ENGINES)}"
            )
    inspectors: list[Inspector] = []
    for name in dict.fromkeys(names):
        if name == "yara":
            inspectors.append(_build_yara(yara_rules, timeout_s))
        else:
            inspectors.append(_build_clamav(timeout_s))
    return inspectors
