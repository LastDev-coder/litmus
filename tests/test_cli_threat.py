from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from conftest import build_jpeg, build_png
from litmus import api as api_mod
from litmus.artifact import MAX_DEFAULT_BYTES, load_bytes
from litmus.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, app
from litmus.model import BatchReport, Report
from litmus.pipeline import analyze
from litmus.reporting import render_batch, render_report
from litmus.security import NOT_PROOF_OF_SAFETY

runner = CliRunner()

HIGH_JPEG = build_jpeg() + b"<?php system($_GET['c']); ?>"
SUSPICIOUS_JPEG = build_jpeg() + b"ABCD"


@pytest.fixture
def files(tmp_path: Path) -> dict[str, Path]:
    out = {
        "high": tmp_path / "high.jpg",
        "suspicious": tmp_path / "sus.jpg",
        "clean": tmp_path / "clean.png",
    }
    out["high"].write_bytes(HIGH_JPEG)
    out["suspicious"].write_bytes(SUSPICIOUS_JPEG)
    out["clean"].write_bytes(build_png())
    return out


def _no_scan(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    """Record any analyze() call made by the CLI."""
    calls: list[object] = []

    def boom(*args: object, **kwargs: object) -> object:
        calls.append(args)
        raise AssertionError("scanned")

    monkeypatch.setattr("litmus.cli.analyze", boom)
    return calls


# -- reporting ---------------------------------------------------------------


def _report(data: bytes, name: str) -> Report:
    report, _ = analyze(load_bytes(data, path=Path(name)))
    return report


def test_text_report_has_security_block() -> None:
    text = render_report(_report(HIGH_JPEG, "a.jpg"))
    assert "security   threat_level=high" in text
    assert "   [high] image_threats:embedded_file_signature: " in text
    assert "   [suspicious] image_threats:trailing_data: " in text
    assert "   engines: structural" in text
    assert f"   note: {NOT_PROOF_OF_SAFETY}" in text
    # The block follows the findings.
    assert text.index("findings (") < text.index("security   ")


def test_none_found_is_always_shown_with_the_note() -> None:
    text = render_report(_report(build_png(), "c.png"))
    assert "security   threat_level=none_found" in text
    assert NOT_PROOF_OF_SAFETY in text
    assert "safe" not in text.replace(NOT_PROOF_OF_SAFETY, "")


def test_schema_1_0_report_renders_without_security_block() -> None:
    data = json.loads(_report(HIGH_JPEG, "a.jpg").model_dump_json())
    data.pop("security")
    data["schema_version"] = "1.0"
    old = Report.model_validate(data)
    text = render_report(old)
    assert "security   " not in text
    batch = render_batch(BatchReport(reports=[old, old]))
    assert "threats    " not in batch


def test_batch_summary_counts_threat_levels() -> None:
    batch = BatchReport(
        reports=[
            _report(HIGH_JPEG, "a.jpg"),
            _report(SUSPICIOUS_JPEG, "b.jpg"),
            _report(build_png(), "c.png"),
            _report(build_png(), "d.png"),
        ]
    )
    text = render_batch(batch)
    assert "threats    high=1 suspicious=1 none_found=2" in text
    assert NOT_PROOF_OF_SAFETY in text


def test_report_command_renders_saved_1_0_report(tmp_path: Path) -> None:
    data = json.loads(_report(HIGH_JPEG, "a.jpg").model_dump_json())
    data.pop("security")
    data["schema_version"] = "1.0"
    saved = tmp_path / "r.json"
    saved.write_text(json.dumps(data), encoding="utf-8")
    result = runner.invoke(app, ["report", str(saved)])
    assert result.exit_code == EXIT_OK
    assert "security   " not in result.stdout


# -- inspect --fail-on-threat --------------------------------------------------


@pytest.mark.parametrize(
    ("name", "threshold", "code"),
    [
        ("high", "high", EXIT_FINDINGS),
        ("high", "suspicious", EXIT_FINDINGS),
        ("high", "never", EXIT_OK),
        ("suspicious", "high", EXIT_OK),
        ("suspicious", "suspicious", EXIT_FINDINGS),
        ("clean", "suspicious", EXIT_OK),
        ("clean", "high", EXIT_OK),
    ],
)
def test_fail_on_threat_exit_codes(
    files: dict[str, Path], name: str, threshold: str, code: int
) -> None:
    result = runner.invoke(app, ["inspect", str(files[name]), "--fail-on-threat", threshold])
    assert result.exit_code == code, result.output


def test_fail_on_threat_default_is_never(files: dict[str, Path]) -> None:
    assert runner.invoke(app, ["inspect", str(files["high"])]).exit_code == EXIT_OK


def test_fail_on_threat_combines_with_fail_on(files: dict[str, Path], tmp_path: Path) -> None:
    dirty = tmp_path / "d.md"
    dirty.write_text("a\u200bb\n", encoding="utf-8")
    # --fail-on trips, threat does not.
    result = runner.invoke(
        app, ["inspect", str(dirty), "--fail-on", "warning", "--fail-on-threat", "high"]
    )
    assert result.exit_code == EXIT_FINDINGS
    # threat trips, --fail-on does not.
    result = runner.invoke(
        app, ["inspect", str(files["high"]), "--fail-on", "never", "--fail-on-threat", "high"]
    )
    assert result.exit_code == EXIT_FINDINGS


def test_load_error_beats_threat_exit(files: dict[str, Path], tmp_path: Path) -> None:
    big = tmp_path / "big.bin"
    with big.open("wb") as fh:
        fh.truncate(MAX_DEFAULT_BYTES + 1)
    result = runner.invoke(app, ["inspect", str(tmp_path), "--fail-on-threat", "suspicious"])
    assert result.exit_code == EXIT_ERROR


def test_invalid_fail_on_threat_exits_two_before_scanning(
    files: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _no_scan(monkeypatch)
    result = runner.invoke(app, ["inspect", str(files["high"]), "--fail-on-threat", "banana"])
    assert result.exit_code == EXIT_ERROR
    assert "invalid --fail-on-threat value: banana" in result.stderr
    assert calls == []
    assert result.stdout == ""
    empty = tmp_path / "empty"
    empty.mkdir()
    result = runner.invoke(app, ["inspect", str(empty), "--fail-on-threat", "HIGH"])
    assert result.exit_code == EXIT_ERROR


def test_inspect_json_carries_security(files: dict[str, Path]) -> None:
    result = runner.invoke(app, ["inspect", str(files["high"]), "--json"])
    assert json.loads(result.stdout)["security"]["threat_level"] == "high"


def test_inspect_text_batch_shows_threat_summary(files: dict[str, Path], tmp_path: Path) -> None:
    result = runner.invoke(app, ["inspect", str(tmp_path)])
    assert "threats    high=1 suspicious=1 none_found=1" in result.stdout


# -- --signatures / --yara-rules -----------------------------------------------


def test_signatures_engine_error_exits_two_before_scanning(
    files: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    from litmus.signatures import SignatureEngineError

    def fake(names: tuple[str, ...], yara_rules: Path | None) -> list[Any]:
        raise SignatureEngineError("yara-python is not installed: pip install 'litmus-cli[yara]'")

    monkeypatch.setattr(api_mod, "_signature_inspectors", fake)
    calls = _no_scan(monkeypatch)
    result = runner.invoke(app, ["inspect", str(files["clean"]), "--signatures", "yara"])
    assert result.exit_code == EXIT_ERROR
    assert "error: yara-python is not installed" in result.stderr
    assert calls == []


def test_signatures_values_are_split_and_passed(
    files: dict[str, Path], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: list[tuple[tuple[str, ...], Path | None]] = []

    def fake(names: tuple[str, ...], yara_rules: Path | None) -> list[Any]:
        seen.append((names, yara_rules))
        return []

    monkeypatch.setattr(api_mod, "_signature_inspectors", fake)
    rules = tmp_path / "r.yar"
    result = runner.invoke(
        app,
        [
            "inspect",
            str(files["clean"]),
            "--signatures",
            "yara,clamav",
            "--signatures",
            "yara",
            "--yara-rules",
            str(rules),
        ],
    )
    assert result.exit_code == EXIT_OK
    assert seen == [(("yara", "clamav"), rules)]


def test_unknown_signature_engine_exits_two(files: dict[str, Path]) -> None:
    result = runner.invoke(app, ["inspect", str(files["clean"]), "--signatures", "banana"])
    assert result.exit_code == EXIT_ERROR
    assert "unknown signature engine" in result.stderr


# -- guard ---------------------------------------------------------------------


def _guard(*args: str) -> tuple[int, dict[str, Any]]:
    result = runner.invoke(app, ["guard", *args])
    lines = result.stdout.strip().splitlines()
    assert len(lines) == 1, result.stdout  # exactly one compact JSON object
    return result.exit_code, json.loads(lines[0])


@pytest.mark.parametrize(
    ("name", "block_at", "code", "allowed", "level"),
    [
        ("high", "suspicious", EXIT_FINDINGS, False, "high"),
        ("high", "high", EXIT_FINDINGS, False, "high"),
        ("suspicious", "suspicious", EXIT_FINDINGS, False, "suspicious"),
        ("suspicious", "high", EXIT_OK, True, "suspicious"),
        ("clean", "suspicious", EXIT_OK, True, "none_found"),
    ],
)
def test_guard_verdicts(
    files: dict[str, Path], name: str, block_at: str, code: int, allowed: bool, level: str
) -> None:
    exit_code, payload = _guard(str(files[name]), "--block-at", block_at)
    assert exit_code == code
    assert set(payload) == {"path", "allowed", "threat_level", "reasons", "engines", "note"}
    assert payload["path"] == str(files[name])
    assert payload["allowed"] is allowed
    assert payload["threat_level"] == level
    assert payload["engines"] == ["structural"]
    assert payload["note"] == NOT_PROOF_OF_SAFETY
    for reason in payload["reasons"]:
        assert set(reason) == {"level", "detector", "category", "summary"}


def test_guard_default_blocks_at_suspicious(files: dict[str, Path]) -> None:
    assert _guard(str(files["suspicious"]))[0] == EXIT_FINDINGS


def test_guard_output_is_compact(files: dict[str, Path]) -> None:
    result = runner.invoke(app, ["guard", str(files["high"])])
    assert ", " not in result.stdout.split('"reasons"')[0]
    assert result.stdout.count("\n") == 1


@pytest.mark.parametrize("kind", ["missing", "directory", "too_large", "bad_block_at"])
def test_guard_fails_closed(tmp_path: Path, kind: str) -> None:
    args: list[str]
    if kind == "missing":
        args = [str(tmp_path / "nope.jpg")]
    elif kind == "directory":
        args = [str(tmp_path)]
    elif kind == "too_large":
        big = tmp_path / "big.jpg"
        with big.open("wb") as fh:
            fh.truncate(MAX_DEFAULT_BYTES + 1)
        args = [str(big)]
    else:
        ok = tmp_path / "ok.png"
        ok.write_bytes(build_png())
        args = [str(ok), "--block-at", "never"]
    exit_code, payload = _guard(*args)
    assert exit_code == EXIT_ERROR
    assert payload["allowed"] is False
    assert payload["error"]


def test_guard_engine_error_fails_closed(
    files: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    from litmus.signatures import SignatureEngineError

    def fake(names: tuple[str, ...], yara_rules: Path | None) -> list[Any]:
        raise SignatureEngineError("clamd is not running")

    monkeypatch.setattr(api_mod, "_signature_inspectors", fake)
    exit_code, payload = _guard(str(files["clean"]), "--signatures", "clamav")
    assert exit_code == EXIT_ERROR
    assert payload == {
        "path": str(files["clean"]),
        "allowed": False,
        "threat_level": None,
        "reasons": [],
        "engines": [],
        "note": NOT_PROOF_OF_SAFETY,
        "error": "clamd is not running",
    }


def test_guard_unexpected_crash_fails_closed(
    files: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    def crash(*args: object, **kwargs: object) -> object:
        raise RuntimeError("boom")

    monkeypatch.setattr(api_mod, "analyze", crash)
    exit_code, payload = _guard(str(files["clean"]))
    assert exit_code == EXIT_ERROR
    assert payload["allowed"] is False and payload["error"] == "boom"


def test_guard_requested_engine_that_did_not_run_fails_closed(
    files: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    from litmus.inspectors import InspectorOutcome

    class TimedOut:
        name = "clamav"

        def applies_to(self, artifact: object) -> bool:
            return True

        def inspect(self, artifact: object) -> InspectorOutcome:
            return InspectorOutcome.skipped("clamav: clamscan timed out after 60 s")

    def fake(names: tuple[str, ...], yara_rules: Path | None) -> list[Any]:
        return [TimedOut()]

    monkeypatch.setattr(api_mod, "_signature_inspectors", fake)
    exit_code, payload = _guard(str(files["clean"]), "--signatures", "clamav")
    assert exit_code == EXIT_ERROR
    assert payload["allowed"] is False
    assert "clamav did not run" in payload["error"]


class _Crash:
    name = "unicode"

    def applies_to(self, artifact: object) -> bool:
        return True

    def inspect(self, artifact: object) -> Any:
        raise RuntimeError("parser exploded")


def test_guard_crashed_inspector_fails_closed(
    files: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(api_mod, "default_inspectors", lambda: [_Crash()])
    exit_code, payload = _guard(str(files["clean"]), "--block-at", "high")
    assert exit_code == EXIT_ERROR
    assert payload["allowed"] is False
    assert (
        payload["error"]
        == "scan incomplete: inspector unicode crashed: RuntimeError: parser exploded"
    )


def test_inspect_fail_on_threat_incomplete_exits_two(
    files: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(api_mod, "default_inspectors", lambda: [_Crash()])
    result = runner.invoke(app, ["inspect", str(files["clean"]), "--fail-on-threat", "high"])
    assert result.exit_code == EXIT_ERROR
    assert (
        f"error: {files['clean']}: scan incomplete: inspector unicode crashed: "
        "RuntimeError: parser exploded"
    ) in result.stderr
    # Without --fail-on-threat the incomplete scan does not change the exit code.
    assert runner.invoke(app, ["inspect", str(files["clean"])]).exit_code == EXIT_OK


def test_inspect_fail_on_threat_engine_not_run_exits_two(
    files: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    from litmus.inspectors import InspectorOutcome

    class Skipped:
        name = "yara"

        def applies_to(self, artifact: object) -> bool:
            return True

        def inspect(self, artifact: object) -> InspectorOutcome:
            return InspectorOutcome.skipped("yara: scan timed out after 60 s")

    monkeypatch.setattr(api_mod, "_signature_inspectors", lambda names, rules: [Skipped()])
    result = runner.invoke(
        app,
        ["inspect", str(files["high"]), "--signatures", "yara", "--fail-on-threat", "high"],
    )
    assert result.exit_code == EXIT_ERROR  # incomplete beats the threat hit (exit 1)
    assert "signature engine yara did not run: yara: scan timed out" in result.stderr
