"""Command-line interface.

Exit codes (stable, CI-suitable):

* ``0`` success, nothing at or above the ``--fail-on`` / ``--fail-on-threat`` threshold
* ``1`` findings at or above a threshold, a rejected transformation, or (``guard``)
  a blocked file
* ``2`` usage error, unreadable input, unknown option, or signature-engine error

A threat level of ``none_found`` is never proof that a file is safe.
"""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Collection
from pathlib import Path
from typing import NoReturn

import typer

from . import api
from .artifact import Artifact, ArtifactError, load_path, walk
from .io import SafeWriteError, safe_write
from .model import TOOL_VERSION, ArtifactKind, BatchReport, Report, Severity, ThreatLevel
from .pipeline import TransformOptions, analyze
from .providers import capabilities as provider_capabilities
from .reporting import render_batch, render_capabilities, render_report
from .security import NOT_PROOF_OF_SAFETY, at_least
from .security_report import format_for_path, render_security_report
from .transform import PROFILES, TRANSFORMS, resolve_operations
from .validate import DEFAULT_MIN_LEXICAL_SIMILARITY, validate_text

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

_SEVERITY_ORDER = {Severity.INFO: 0, Severity.NOTICE: 1, Severity.WARNING: 2}

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help=(
        "AI provenance inspector and quality-preserving transformation system. "
        "Runs entirely locally; no artifact leaves this machine."
    ),
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"litmus {TOOL_VERSION}")
        raise typer.Exit()


@app.callback()
def _root(
    version: bool = typer.Option(
        False,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show the version and exit.",
    ),
) -> None:
    """AI provenance inspector and quality-preserving transformation system."""


def _configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )


def _collect(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if not path.exists():
            typer.echo(f"error: no such path: {path}", err=True)
            raise typer.Exit(EXIT_ERROR)
        files.extend(walk(path))
    return files


def _load(path: Path) -> Artifact:
    return load_path(path)


def _threshold_hit(report: Report, fail_on: str) -> bool:
    if fail_on == "never":
        return False
    try:
        minimum = _SEVERITY_ORDER[Severity(fail_on)]
    except ValueError:
        typer.echo(f"error: invalid --fail-on value: {fail_on}", err=True)
        raise typer.Exit(EXIT_ERROR) from None
    return any(_SEVERITY_ORDER[f.severity] >= minimum for f in report.inspection.findings)


_THREAT_CHOICES = ("never", "suspicious", "high")
_FAIL_ON_THREAT_HELP = (
    "Exit 1 when any file's threat level is at or above this: suspicious|high|never. "
    "Exit 2 if a requested signature engine did not run or an inspector crashed. "
    "'none_found' is not proof that a file is safe."
)
_SIGNATURES_HELP = (
    "Also run a known-signature engine: yara|clamav. Repeatable or comma-separated. "
    "Needs the matching optional extra."
)
_YARA_RULES_HELP = "Custom YARA rules path; requires --signatures yara."


def _threat_option(value: str, option: str, *, allow_never: bool) -> ThreatLevel | None:
    """Parse a threat threshold; ``None`` means never. Raises ValueError with a message."""
    choices = _THREAT_CHOICES if allow_never else _THREAT_CHOICES[1:]
    if value not in choices:
        raise ValueError(f"invalid {option} value: {value} (choose from {'|'.join(choices)})")
    return None if value == "never" else ThreatLevel(value)


def _parse_threat_or_exit(value: str, option: str, *, allow_never: bool) -> ThreatLevel | None:
    try:
        return _threat_option(value, option, allow_never=allow_never)
    except ValueError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(EXIT_ERROR) from None


def _scanner_or_exit(signatures: list[str] | None, yara_rules: Path | None) -> api.Scanner:
    """Build the scanner (and any signature engines) before anything is scanned."""
    if not signatures and yara_rules is None:
        return api.Scanner()
    from .signatures import SignatureEngineError

    try:
        return api.Scanner(signatures=signatures or [], yara_rules=yara_rules)
    except SignatureEngineError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(EXIT_ERROR) from None


def _emit(batch: BatchReport, as_json: bool, verbose: bool) -> None:
    if as_json:
        payload = batch if len(batch.reports) != 1 or batch.errors else batch.reports[0]
        typer.echo(payload.model_dump_json(indent=2))
    else:
        typer.echo(render_batch(batch, verbose=verbose))


_SECURITY_REPORT_HELP = (
    "Also write a plain-language security report to this file (.html or .md): each threat "
    "explained, how serious it is, and what to do. Critical files are listed first."
)


def _report_format_or_exit(path: Path | None) -> str | None:
    """Validate the report path before any scanning, so a typo wastes no time."""
    if path is None:
        return None
    try:
        return format_for_path(path)
    except ValueError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(EXIT_ERROR) from None


def _write_security_report(
    batch: BatchReport, path: Path, fmt: str, requested: Collection[str]
) -> None:
    text = render_security_report(batch, fmt=fmt, requested_engines=requested)
    try:
        safe_write(path, text.encode("utf-8"))
    except (SafeWriteError, OSError) as exc:
        typer.echo(f"error: cannot write security report: {exc}", err=True)
        raise typer.Exit(EXIT_ERROR) from None
    typer.echo(f"security report written to {path}", err=True)


@app.command("inspect")
def inspect_cmd(
    paths: list[Path] = typer.Argument(..., help="Files or directories to inspect."),
    json_output: bool = typer.Option(False, "--json", help="Emit the machine-readable report."),
    fail_on: str = typer.Option(
        "never",
        "--fail-on",
        help="Exit 1 when a finding of this severity or higher exists: info|notice|warning|never.",
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Include locations and details."),
    fail_on_threat: str = typer.Option("never", "--fail-on-threat", help=_FAIL_ON_THREAT_HELP),
    signatures: list[str] | None = typer.Option(None, "--signatures", help=_SIGNATURES_HELP),
    yara_rules: Path | None = typer.Option(None, "--yara-rules", help=_YARA_RULES_HELP),
    security_report: Path | None = typer.Option(
        None, "--security-report", help=_SECURITY_REPORT_HELP
    ),
) -> None:
    """Inspect artifacts for locally detectable provenance signals and threat indicators."""
    _configure_logging(verbose)
    threat_threshold = _parse_threat_or_exit(fail_on_threat, "--fail-on-threat", allow_never=True)
    report_format = _report_format_or_exit(security_report)
    scanner = _scanner_or_exit(signatures, yara_rules)
    inspectors = scanner.inspectors
    batch = BatchReport()
    for path in _collect(paths):
        try:
            report, _ = analyze(_load(path), inspectors=inspectors)
        except ArtifactError as exc:
            batch.errors.append({"path": str(path), "error": str(exc)})
            continue
        batch.reports.append(report)

    _emit(batch, json_output, verbose)
    if security_report is not None and report_format is not None:
        _write_security_report(batch, security_report, report_format, scanner.requested_engines)
    if batch.errors:
        raise typer.Exit(EXIT_ERROR)
    if threat_threshold is not None:
        # Fail closed: a threat verdict from an incomplete scan is not a verdict.
        incomplete = False
        for r in batch.reports:
            gaps = api.incomplete_reasons(r, scanner.requested_engines)
            if gaps:
                incomplete = True
                typer.echo(
                    f"error: {r.artifact.path}: scan incomplete: {'; '.join(gaps)}", err=True
                )
        if incomplete:
            raise typer.Exit(EXIT_ERROR)
    findings_hit = any(_threshold_hit(r, fail_on) for r in batch.reports)
    threat_hit = threat_threshold is not None and any(
        r.security is not None and at_least(r.security.threat_level, threat_threshold)
        for r in batch.reports
    )
    if findings_hit or threat_hit:
        raise typer.Exit(EXIT_FINDINGS)


@app.command("transform")
def transform_cmd(
    paths: list[Path] = typer.Argument(..., help="Files or directories to transform."),
    profile: str = typer.Option(
        "standard", "--profile", help=f"One of: {', '.join(sorted(PROFILES))}."
    ),
    operation: list[str] | None = typer.Option(
        None, "--op", help="Explicit operation id; repeatable. Overrides --profile."
    ),
    in_place: bool = typer.Option(False, "--in-place", help="Rewrite the files on disk."),
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Write the result here. Single input only."
    ),
    backup: bool = typer.Option(
        False, "--backup", help="Write a .bak copy before rewriting in place."
    ),
    force: bool = typer.Option(
        False, "--force", help="Write transformed code even when preservation was not proven."
    ),
    min_similarity: float = typer.Option(
        DEFAULT_MIN_LEXICAL_SIMILARITY,
        "--min-similarity",
        help="Reject the transformation below this lexical similarity.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit the machine-readable report."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Apply validated, deterministic normalization.

    Nothing is written unless validation passed. By default the result is
    printed to stdout for a single file; use --in-place or --output to persist.
    """
    _configure_logging(verbose)
    files = _collect(paths)
    if output is not None and len(files) != 1:
        typer.echo("error: --output requires exactly one input file", err=True)
        raise typer.Exit(EXIT_ERROR)
    if output is not None and in_place:
        typer.echo("error: --output and --in-place are mutually exclusive", err=True)
        raise typer.Exit(EXIT_ERROR)

    # Validate the profile/op names once, before any file is touched, so a typo
    # can never leave a batch half-rewritten.
    try:
        resolve_operations(profile, list(operation) if operation else None)
    except KeyError as exc:
        typer.echo(f"error: {exc.args[0]}", err=True)
        raise typer.Exit(EXIT_ERROR) from None

    options = TransformOptions(
        profile=profile,
        operations=list(operation) if operation else None,
        min_lexical_similarity=min_similarity,
        force_code=force,
    )

    batch = BatchReport()
    rejected = False
    for path in files:
        try:
            art = _load(path)
            report, data = analyze(art, options=options)
        except ArtifactError as exc:
            batch.errors.append({"path": str(path), "error": str(exc)})
            continue
        except KeyError as exc:
            typer.echo(f"error: {exc.args[0]}", err=True)
            raise typer.Exit(EXIT_ERROR) from None
        batch.reports.append(report)

        if not report.transformation.accepted:
            rejected = True
            continue
        try:
            if in_place:
                if data != art.data:
                    safe_write(path, data, backup=backup)
            elif output is not None:
                safe_write(output, data, backup=backup)
            elif not json_output and len(files) == 1:
                sys.stdout.buffer.write(data)
                return
        except SafeWriteError as exc:
            batch.errors.append({"path": str(path), "error": str(exc)})

    _emit(batch, json_output, verbose)
    if batch.errors:
        raise typer.Exit(EXIT_ERROR)
    if rejected:
        raise typer.Exit(EXIT_FINDINGS)


@app.command("validate")
def validate_cmd(
    before: Path = typer.Argument(..., help="Original text artifact."),
    after: Path = typer.Argument(..., help="Transformed text artifact."),
    min_similarity: float = typer.Option(DEFAULT_MIN_LEXICAL_SIMILARITY, "--min-similarity"),
    json_output: bool = typer.Option(False, "--json"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Validate an existing before/after pair produced by any means."""
    _configure_logging(verbose)
    try:
        a, b = _load(before), _load(after)
    except ArtifactError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(EXIT_ERROR) from None
    if a.text is None or b.text is None:
        typer.echo("error: both inputs must be decodable UTF-8 text", err=True)
        raise typer.Exit(EXIT_ERROR)

    result = validate_text(a.text, b.text, min_lexical_similarity=min_similarity)
    if json_output:
        typer.echo(result.model_dump_json(indent=2))
    else:
        typer.echo(f"validation all_passed={result.all_passed}")
        for check in result.checks:
            state = {True: "pass", False: "FAIL", None: "n/a "}[check.passed]
            typer.echo(f"   [{state}] {check.name}: {check.detail}")
    if result.all_passed is False:
        raise typer.Exit(EXIT_FINDINGS)


@app.command("capabilities")
def capabilities_cmd(
    provider: str | None = typer.Option(None, "--provider", help="Filter by provider."),
    kind: str | None = typer.Option(
        None, "--kind", help="Filter by artifact kind: text|source_code|binary."
    ),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Show what each provider marks and whether anyone else can verify it."""
    artifact_kind = None
    if kind is not None:
        try:
            artifact_kind = ArtifactKind(kind)
        except ValueError:
            typer.echo(f"error: invalid --kind: {kind}", err=True)
            raise typer.Exit(EXIT_ERROR) from None
    rows = provider_capabilities(provider, artifact_kind)
    if json_output:
        typer.echo(json.dumps([r.model_dump(mode="json") for r in rows], indent=2))
    else:
        typer.echo(render_capabilities(rows))


@app.command("operations")
def operations_cmd(
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """List the available transformation operations and profiles."""
    if json_output:
        typer.echo(
            json.dumps(
                {
                    "operations": {
                        t.id: {
                            "description": t.description,
                            "semantics_preserving": t.semantics_preserving,
                            "note": t.note,
                        }
                        for t in TRANSFORMS.values()
                    },
                    "profiles": PROFILES,
                },
                indent=2,
            )
        )
        return
    typer.echo("operations")
    for t in TRANSFORMS.values():
        typer.echo(f"   {t.id}: {t.description}")
        if t.note:
            typer.echo(f"      note: {t.note}")
    typer.echo("")
    typer.echo("profiles")
    for name, ops in PROFILES.items():
        typer.echo(f"   {name}: {', '.join(ops)}")


@app.command("report")
def report_cmd(
    path: Path = typer.Argument(..., help="A JSON report previously written with --json."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
    security_report: Path | None = typer.Option(
        None, "--security-report", help=_SECURITY_REPORT_HELP
    ),
) -> None:
    """Render a saved JSON report as human-readable text."""
    report_format = _report_format_or_exit(security_report)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        typer.echo(f"error: cannot read report: {exc}", err=True)
        raise typer.Exit(EXIT_ERROR) from None
    try:
        if "reports" in payload:
            batch = BatchReport.model_validate(payload)
            text = render_batch(batch, verbose=verbose)
        else:
            single = Report.model_validate(payload)
            batch = BatchReport(reports=[single])
            text = render_report(single, verbose=verbose)
    except Exception as exc:  # noqa: BLE001 - a malformed report is a user error
        typer.echo(f"error: not a valid report: {exc}", err=True)
        raise typer.Exit(EXIT_ERROR) from None
    typer.echo(text)
    if security_report is not None and report_format is not None:
        _write_security_report(batch, security_report, report_format, ())


@app.command("serve")
def serve_cmd(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address; loopback by default."),
    port: int = typer.Option(8765, "--port", help="Port to listen on."),
    no_browser: bool = typer.Option(False, "--no-browser", help="Do not open a browser."),
) -> None:
    """Start a local drag-and-drop web UI. Files are analysed in memory; nothing is uploaded."""
    from .server import serve

    serve(host=host, port=port, open_browser=not no_browser)


@app.command("guard")
def guard_cmd(
    path: Path = typer.Argument(..., help="The file to check (for example an uploaded file)."),
    block_at: str = typer.Option(
        "suspicious", "--block-at", help="Block at this threat level or higher: suspicious|high."
    ),
    signatures: list[str] | None = typer.Option(None, "--signatures", help=_SIGNATURES_HELP),
    yara_rules: Path | None = typer.Option(None, "--yara-rules", help=_YARA_RULES_HELP),
) -> None:
    """Check one file and print a single JSON verdict (an upload gate).

    Exit 0 allowed, 1 blocked, 2 error. On error the JSON says "allowed": false;
    treat every non-zero exit as blocked. "allowed" is not proof of safety.
    """

    def fail(message: str) -> NoReturn:
        payload = {
            "path": str(path),
            "allowed": False,
            "threat_level": None,
            "reasons": [],
            "engines": [],
            "note": NOT_PROOF_OF_SAFETY,
            "error": message,
        }
        typer.echo(json.dumps(payload, separators=(",", ":")))
        raise typer.Exit(EXIT_ERROR)

    try:
        threshold = _threat_option(block_at, "--block-at", allow_never=False)
    except ValueError as exc:
        fail(str(exc))
    assert threshold is not None
    # Fail closed: any error (bad engine, unreadable or oversized file, an
    # unexpected crash) is reported as JSON with "allowed": false and exit 2.
    try:
        scanner = api.Scanner(signatures=signatures or [], yara_rules=yara_rules)
        if not path.is_file():
            fail(f"not a regular file: {path}")
        verdict = scanner.scan_path(path, block_at=threshold)
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001 - an upload gate must never fail open
        fail(str(exc) or type(exc).__name__)
    # A requested engine that did not run on this file, or a crashed inspector, is an error.
    if not verdict.complete:
        fail(f"scan incomplete: {'; '.join(verdict.incomplete_reasons)}")
    payload = api.verdict_json(verdict, str(path))
    typer.echo(json.dumps(payload, separators=(",", ":")))
    if not verdict.allowed:
        raise typer.Exit(EXIT_FINDINGS)


@app.command("watch")
def watch_cmd(
    directory: Path = typer.Argument(..., help="Directory to watch (for example an upload dir)."),
    interval: float = typer.Option(
        2.0,
        "--interval",
        help="Seconds between polls. A file is scanned once two polls see the same size "
        "and modification time.",
    ),
    existing: bool = typer.Option(
        True, "--existing/--no-existing", help="Scan files already present at start."
    ),
    signatures: list[str] | None = typer.Option(None, "--signatures", help=_SIGNATURES_HELP),
    yara_rules: Path | None = typer.Option(None, "--yara-rules", help=_YARA_RULES_HELP),
    quarantine: Path | None = typer.Option(
        None,
        "--quarantine",
        help="Move files at or above --quarantine-level into this directory, with a "
        ".litmus.json report beside each. Nothing is ever deleted.",
    ),
    quarantine_level: str = typer.Option(
        "high",
        "--quarantine-level",
        help="Quarantine at this threat level or higher: suspicious|high.",
    ),
    quarantine_incomplete: bool = typer.Option(
        False,
        "--quarantine-incomplete",
        help="Also quarantine files whose scan was incomplete (a requested signature engine "
        "did not run or an inspector crashed). Default: leave them in place and log an error.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Print one JSON line per file."),
    once: bool = typer.Option(
        False,
        "--once",
        help="Poll twice, --interval apart, then exit: 1 if a file is at or above "
        "--quarantine-level or --fail-on-threat, 2 on errors or incomplete scans, else 0.",
    ),
    fail_on_threat: str = typer.Option("never", "--fail-on-threat", help=_FAIL_ON_THREAT_HELP),
) -> None:
    """Watch a directory and scan new or changed files once they stop changing.

    Polls the tree; symlinks are never followed. Press Ctrl-C to stop.
    """
    from .watch import Watcher, WatchError, WatchEvent, at_or_above

    level = _parse_threat_or_exit(quarantine_level, "--quarantine-level", allow_never=False)
    assert level is not None
    threat_threshold = _parse_threat_or_exit(fail_on_threat, "--fail-on-threat", allow_never=True)
    scanner = _scanner_or_exit(signatures, yara_rules)

    def report_event(event: WatchEvent) -> None:
        if event.error is not None:
            typer.echo(f"error      {event.path}: {event.error}", err=True)
        verdict = event.verdict
        if verdict is None:
            return
        if json_output:
            payload = api.verdict_json(verdict, str(event.path))
            del payload["allowed"]
            payload["complete"] = verdict.complete
            payload["incomplete_reasons"] = list(verdict.incomplete_reasons)
            payload["action"] = event.action
            payload["quarantine_path"] = (
                str(event.quarantine_path) if event.quarantine_path else None
            )
            typer.echo(json.dumps(payload, separators=(",", ":")))
            return
        top = [r for r in verdict.reasons if r.level is verdict.threat_level]
        if top:
            detail = top[0].summary
        elif not verdict.complete:
            detail = "scan incomplete: " + "; ".join(verdict.incomplete_reasons)
        else:
            detail = "no threat indicators found (not proof of safety)"
        typer.echo(f"{verdict.threat_level.value}  {event.path}  {detail}")
        if event.quarantine_path is not None:
            typer.echo(f"quarantined  {event.path} -> {event.quarantine_path}")

    try:
        watcher = Watcher(
            directory,
            scanner=scanner,
            quarantine=quarantine,
            quarantine_level=level,
            quarantine_incomplete=quarantine_incomplete,
            scan_existing=existing,
            interval=interval,
            on_event=report_event,
        )
    except WatchError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(EXIT_ERROR) from None

    if not json_output:
        typer.echo(f"note: {NOT_PROOF_OF_SAFETY}", err=True)
    if once:
        events = watcher.run_once()
        if any(e.error is not None for e in events):
            raise typer.Exit(EXIT_ERROR)
        if at_or_above(events, level) or (
            threat_threshold is not None and at_or_above(events, threat_threshold)
        ):
            raise typer.Exit(EXIT_FINDINGS)
        return
    try:
        watcher.run_forever()
    except KeyboardInterrupt:
        typer.echo("stopped", err=True)


def main() -> None:
    app()


__all__ = ["app", "main"]
