from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from conftest import build_jpeg, build_png
from litmus import api as api_mod
from litmus.api import Scanner
from litmus.artifact import MAX_DEFAULT_BYTES
from litmus.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, app
from litmus.model import Report, ThreatLevel
from litmus.security import NOT_PROOF_OF_SAFETY
from litmus.watch import Watcher, WatchError, WatchEvent

runner = CliRunner()

HIGH_JPEG = build_jpeg() + b"<?php system($_GET['c']); ?>"
HIGH_JPEG_2 = build_jpeg() + b"<?php passthru($_GET['x']); ?>"
SUSPICIOUS_JPEG = build_jpeg() + b"ABCD"
CLEAN_PNG = build_png()


def _sha16(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


def _watcher(root: Path, **kwargs: Any) -> tuple[Watcher, list[WatchEvent], list[float]]:
    events: list[WatchEvent] = []
    sleeps: list[float] = []
    watcher = Watcher(root, sleep=sleeps.append, on_event=events.append, **kwargs)
    return watcher, events, sleeps


def _names(events: list[WatchEvent]) -> list[str]:
    return [e.path.name for e in events]


def _touch(path: Path, data: bytes, mtime_ns: int) -> None:
    path.write_bytes(data)
    os.utime(path, ns=(mtime_ns, mtime_ns))


# -- stability and change detection -------------------------------------------


def test_existing_files_scanned_after_two_polls(tmp_path: Path) -> None:
    (tmp_path / "a.png").write_bytes(CLEAN_PNG)
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.jpg").write_bytes(HIGH_JPEG)
    watcher, events, _ = _watcher(tmp_path)
    assert watcher.poll_once() == []
    scanned = watcher.poll_once()
    assert sorted(_names(scanned)) == ["a.png", "b.jpg"]
    assert events == scanned
    levels = {e.path.name: e.verdict.threat_level for e in scanned if e.verdict}
    assert levels == {"a.png": ThreatLevel.NONE_FOUND, "b.jpg": ThreatLevel.HIGH}
    assert watcher.poll_once() == []  # unchanged: never rescanned


def test_no_existing_ignores_files_present_at_start(tmp_path: Path) -> None:
    old = tmp_path / "old.jpg"
    _touch(old, HIGH_JPEG, 1_000_000_000)
    watcher, _, _ = _watcher(tmp_path, scan_existing=False)
    assert watcher.poll_once() == []
    assert watcher.poll_once() == []
    _touch(old, HIGH_JPEG_2, 2_000_000_000)  # changes later -> scanned
    assert watcher.poll_once() == []
    assert _names(watcher.poll_once()) == ["old.jpg"]


def test_new_file_scanned_only_once_stable(tmp_path: Path) -> None:
    watcher, _, _ = _watcher(tmp_path)
    watcher.poll_once()
    upload = tmp_path / "up.jpg"
    _touch(upload, HIGH_JPEG[:10], 1_000_000_000)  # partial upload
    assert watcher.poll_once() == []
    _touch(upload, HIGH_JPEG[:20], 1_100_000_000)  # still growing
    assert watcher.poll_once() == []
    _touch(upload, HIGH_JPEG, 1_200_000_000)  # finished
    assert watcher.poll_once() == []
    events = watcher.poll_once()  # unchanged across two polls -> scanned
    assert _names(events) == ["up.jpg"]
    assert events[0].verdict is not None
    assert events[0].verdict.threat_level is ThreatLevel.HIGH


def test_changed_file_is_rescanned(tmp_path: Path) -> None:
    path = tmp_path / "a.jpg"
    _touch(path, CLEAN_PNG, 1_000_000_000)
    watcher, _, _ = _watcher(tmp_path)
    watcher.poll_once()
    assert len(watcher.poll_once()) == 1
    assert watcher.poll_once() == []
    # Same size, new mtime: still a change.
    _touch(path, CLEAN_PNG, 2_000_000_000)
    assert watcher.poll_once() == []
    assert len(watcher.poll_once()) == 1


def test_deleted_then_recreated_file_is_rescanned(tmp_path: Path) -> None:
    path = tmp_path / "a.png"
    _touch(path, CLEAN_PNG, 1_000_000_000)
    watcher, _, _ = _watcher(tmp_path)
    watcher.poll_once()
    watcher.poll_once()
    path.unlink()
    watcher.poll_once()
    _touch(path, CLEAN_PNG, 1_000_000_000)
    watcher.poll_once()
    assert len(watcher.poll_once()) == 1


def test_symlinks_and_skip_dirs_are_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "evil.jpg").write_bytes(HIGH_JPEG)
    root = tmp_path / "root"
    root.mkdir()
    (root / "link.jpg").symlink_to(outside / "evil.jpg")
    (root / "linkdir").symlink_to(outside, target_is_directory=True)
    (root / "node_modules").mkdir()
    (root / "node_modules" / "x.jpg").write_bytes(HIGH_JPEG)
    (root / "real.png").write_bytes(CLEAN_PNG)
    watcher, _, _ = _watcher(root)
    watcher.poll_once()
    assert _names(watcher.poll_once()) == ["real.png"]


def test_oversize_file_logged_once(tmp_path: Path) -> None:
    (tmp_path / "big.jpg").write_bytes(HIGH_JPEG)
    watcher, _, _ = _watcher(tmp_path, max_bytes=16)
    watcher.poll_once()
    events = watcher.poll_once()
    assert len(events) == 1 and events[0].verdict is None
    assert events[0].error is not None and "limit" in events[0].error
    assert watcher.poll_once() == []


def test_run_once_polls_twice_with_interval(tmp_path: Path) -> None:
    (tmp_path / "a.png").write_bytes(CLEAN_PNG)
    watcher, _, sleeps = _watcher(tmp_path, interval=0.5)
    assert _names(watcher.run_once()) == ["a.png"]
    assert sleeps == [0.5]


def test_run_forever_propagates_interrupt(tmp_path: Path) -> None:
    calls: list[float] = []

    def sleep(seconds: float) -> None:
        calls.append(seconds)
        if len(calls) == 3:
            raise KeyboardInterrupt

    watcher = Watcher(tmp_path, sleep=sleep, interval=1.0)
    with pytest.raises(KeyboardInterrupt):
        watcher.run_forever()
    assert calls == [1.0, 1.0, 1.0]


def test_invalid_configuration(tmp_path: Path) -> None:
    with pytest.raises(WatchError):
        Watcher(tmp_path / "missing")
    with pytest.raises(WatchError):
        Watcher(tmp_path, interval=0)
    with pytest.raises(WatchError, match="differ"):
        Watcher(tmp_path, quarantine=tmp_path)
    with pytest.raises(WatchError, match="differ"):
        Watcher(tmp_path, quarantine=tmp_path / "." / "sub" / "..")
    real = tmp_path / "realq"
    real.mkdir()
    (tmp_path / "linkq").symlink_to(real, target_is_directory=True)
    with pytest.raises(WatchError, match="symlink"):
        Watcher(tmp_path, quarantine=tmp_path / "linkq")
    afile = tmp_path / "afile"
    afile.write_bytes(b"x")
    with pytest.raises(WatchError, match="not a directory"):
        Watcher(tmp_path, quarantine=afile)


# -- quarantine ----------------------------------------------------------------


def test_quarantine_moves_and_writes_sidecar(tmp_path: Path) -> None:
    root = tmp_path / "up"
    root.mkdir()
    q = tmp_path / "q" / "nested"
    (root / "evil.jpg").write_bytes(HIGH_JPEG)
    (root / "sus.jpg").write_bytes(SUSPICIOUS_JPEG)
    (root / "ok.png").write_bytes(CLEAN_PNG)
    watcher, _, _ = _watcher(root, quarantine=q)
    assert stat.S_IMODE(q.stat().st_mode) == 0o700
    events = watcher.run_once()

    by_name = {e.path.name: e for e in events}
    target = q / f"{_sha16(HIGH_JPEG)}-evil.jpg"
    assert by_name["evil.jpg"].action == "quarantined"
    assert by_name["evil.jpg"].quarantine_path == target
    assert target.read_bytes() == HIGH_JPEG  # moved intact, not deleted
    assert not (root / "evil.jpg").exists()
    sidecar = Report.model_validate_json(
        (q / f"{target.name}.litmus.json").read_text(encoding="utf-8")
    )
    assert sidecar.artifact.sha256 == hashlib.sha256(HIGH_JPEG).hexdigest()
    assert sidecar.security is not None and sidecar.security.threat_level is ThreatLevel.HIGH
    # Below the level (default high): left in place.
    assert by_name["sus.jpg"].action == "none" and (root / "sus.jpg").exists()
    assert by_name["ok.png"].action == "none" and (root / "ok.png").exists()
    assert sorted(p.name for p in q.iterdir()) == [target.name, f"{target.name}.litmus.json"]


def test_quarantine_level_suspicious(tmp_path: Path) -> None:
    root = tmp_path / "up"
    root.mkdir()
    (root / "sus.jpg").write_bytes(SUSPICIOUS_JPEG)
    (root / "ok.png").write_bytes(CLEAN_PNG)
    watcher, _, _ = _watcher(
        root, quarantine=tmp_path / "q", quarantine_level=ThreatLevel.SUSPICIOUS
    )
    events = {e.path.name: e for e in watcher.run_once()}
    assert events["sus.jpg"].action == "quarantined"
    assert events["ok.png"].action == "none"


def test_quarantine_name_collision_gets_suffix(tmp_path: Path) -> None:
    root = tmp_path / "up"
    root.mkdir()
    q = tmp_path / "q"
    watcher, _, _ = _watcher(root, quarantine=q)
    watcher.poll_once()
    base = f"{_sha16(HIGH_JPEG)}-evil.jpg"
    for n, expected in enumerate([base, f"{base}-1", f"{base}-2"]):
        _touch(root / "evil.jpg", HIGH_JPEG, 1_000_000_000 + n)
        watcher.poll_once()
        events = watcher.poll_once()
        assert [e.quarantine_path for e in events] == [q / expected]
        assert (q / f"{expected}.litmus.json").exists()
    assert len(list(q.iterdir())) == 6  # three files + three sidecars; nothing overwritten


def test_quarantine_inside_watched_dir_is_skipped(tmp_path: Path) -> None:
    q = tmp_path / "quarantine"
    q.mkdir()
    (q / "already.jpg").write_bytes(HIGH_JPEG)
    (tmp_path / "evil.jpg").write_bytes(HIGH_JPEG)
    watcher, _, _ = _watcher(tmp_path, quarantine=q)
    events = watcher.run_once()
    assert _names(events) == ["evil.jpg"]
    assert events[0].action == "quarantined"
    assert watcher.poll_once() == [] and watcher.poll_once() == []


def test_changed_before_move_is_rescanned_not_moved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "up"
    root.mkdir()
    path = root / "f.jpg"
    path.write_bytes(HIGH_JPEG)
    watcher, _, _ = _watcher(root, quarantine=tmp_path / "q")
    real_read = Watcher._read
    reads: list[int] = []

    def racing_read(self: Watcher, p: Path) -> tuple[bytes, os.stat_result]:
        data, st = real_read(self, p)
        reads.append(len(data))
        if len(reads) == 1:
            p.write_bytes(CLEAN_PNG)  # replaced right after the scan read it
        return data, st

    monkeypatch.setattr(Watcher, "_read", racing_read)
    events = watcher.run_once()
    assert len(events) == 1
    assert events[0].action == "none"
    assert events[0].verdict is not None
    assert events[0].verdict.threat_level is ThreatLevel.NONE_FOUND  # the new bytes
    assert path.read_bytes() == CLEAN_PNG
    assert list((tmp_path / "q").iterdir()) == []


def test_changed_before_move_quarantines_the_new_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "up"
    root.mkdir()
    (root / "f.jpg").write_bytes(HIGH_JPEG)
    q = tmp_path / "q"
    watcher, _, _ = _watcher(root, quarantine=q)
    real_read = Watcher._read
    count = [0]

    def racing_read(self: Watcher, p: Path) -> tuple[bytes, os.stat_result]:
        data, st = real_read(self, p)
        count[0] += 1
        if count[0] == 1:
            p.write_bytes(HIGH_JPEG_2)
        return data, st

    monkeypatch.setattr(Watcher, "_read", racing_read)
    events = watcher.run_once()
    target = q / f"{_sha16(HIGH_JPEG_2)}-f.jpg"
    assert events[0].quarantine_path == target
    assert target.read_bytes() == HIGH_JPEG_2
    report = json.loads((q / f"{target.name}.litmus.json").read_text(encoding="utf-8"))
    assert report["artifact"]["sha256"] == hashlib.sha256(HIGH_JPEG_2).hexdigest()


def test_failed_move_is_logged_and_watching_continues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "up"
    root.mkdir()
    (root / "a.jpg").write_bytes(HIGH_JPEG)
    (root / "b.png").write_bytes(CLEAN_PNG)
    watcher, _, _ = _watcher(root, quarantine=tmp_path / "q")

    def deny(src: object, dst: object, **kwargs: object) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr("litmus.watch.os.replace", deny)
    monkeypatch.setattr("litmus.watch.os.rename", deny)
    events = {e.path.name: e for e in watcher.run_once()}
    assert events["a.jpg"].action == "none"
    assert events["a.jpg"].error is not None and "denied" in events["a.jpg"].error
    assert (root / "a.jpg").read_bytes() == HIGH_JPEG
    assert events["b.png"].verdict is not None


# -- CLI -----------------------------------------------------------------------


def _cli(*args: str) -> Any:
    return runner.invoke(app, ["watch", *args, "--interval", "0.01"])


def test_cli_once_text_output_and_exit_codes(tmp_path: Path) -> None:
    root = tmp_path / "up"
    root.mkdir()
    (root / "ok.png").write_bytes(CLEAN_PNG)
    result = _cli(str(root), "--once")
    assert result.exit_code == EXIT_OK
    assert result.stdout == (
        f"none_found  {root / 'ok.png'}  no threat indicators found (not proof of safety)\n"
    )
    assert NOT_PROOF_OF_SAFETY in result.stderr

    (root / "sus.jpg").write_bytes(SUSPICIOUS_JPEG)
    assert _cli(str(root), "--once").exit_code == EXIT_OK  # below default level high
    assert _cli(str(root), "--once", "--quarantine-level", "suspicious").exit_code == (
        EXIT_FINDINGS
    )
    assert _cli(str(root), "--once", "--fail-on-threat", "suspicious").exit_code == EXIT_FINDINGS

    (root / "evil.jpg").write_bytes(HIGH_JPEG)
    result = _cli(str(root), "--once")
    assert result.exit_code == EXIT_FINDINGS
    line = next(x for x in result.stdout.splitlines() if "evil.jpg" in x)
    assert line.startswith(f"high  {root / 'evil.jpg'}  1 file or script signature(s)")


def test_cli_once_json_and_quarantine(tmp_path: Path) -> None:
    root = tmp_path / "up"
    root.mkdir()
    q = tmp_path / "q"
    (root / "evil.jpg").write_bytes(HIGH_JPEG)
    (root / "ok.png").write_bytes(CLEAN_PNG)
    result = _cli(str(root), "--once", "--json", "--quarantine", str(q))
    assert result.exit_code == EXIT_FINDINGS
    rows = {Path(r["path"]).name: r for r in map(json.loads, result.stdout.splitlines())}
    assert set(rows) == {"evil.jpg", "ok.png"}
    evil = rows["evil.jpg"]
    assert set(evil) == {
        "path",
        "threat_level",
        "reasons",
        "engines",
        "note",
        "action",
        "quarantine_path",
        "complete",
        "incomplete_reasons",
    }
    assert evil["action"] == "quarantined"
    assert evil["quarantine_path"] == str(q / f"{_sha16(HIGH_JPEG)}-evil.jpg")
    assert rows["ok.png"]["action"] == "none" and rows["ok.png"]["quarantine_path"] is None
    assert rows["ok.png"]["note"] == NOT_PROOF_OF_SAFETY
    assert Path(evil["quarantine_path"]).exists()


def test_cli_once_errors_exit_two(tmp_path: Path) -> None:
    with (tmp_path / "big.jpg").open("wb") as fh:
        fh.truncate(MAX_DEFAULT_BYTES + 1)  # sparse; never read
    result = _cli(str(tmp_path), "--once")
    assert result.exit_code == EXIT_ERROR
    assert "limit" in result.stderr


@pytest.mark.parametrize(
    "extra",
    [
        ["--quarantine-level", "never"],
        ["--fail-on-threat", "banana"],
        ["--interval", "0"],
        ["--quarantine", "SELF"],
    ],
)
def test_cli_usage_errors_exit_two(tmp_path: Path, extra: list[str]) -> None:
    (tmp_path / "a.jpg").write_bytes(HIGH_JPEG)
    extra = [str(tmp_path) if x == "SELF" else x for x in extra]
    result = runner.invoke(app, ["watch", str(tmp_path), "--once", *extra])
    assert result.exit_code == EXIT_ERROR
    assert result.stdout == ""
    assert (tmp_path / "a.jpg").exists()


def test_cli_ctrl_c_exits_zero(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def interrupted(self: Watcher) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(Watcher, "run_forever", interrupted)
    result = runner.invoke(app, ["watch", str(tmp_path)])
    assert result.exit_code == EXIT_OK


# -- review fixes: long names, tree escape, FIFOs, incomplete scans -------------


def _name_bytes(p: Path) -> int:
    return len(os.fsencode(p.name))


@pytest.mark.parametrize("name", ["a" * 235 + ".jpg", "\u00e9" * 117 + ".jpg"])
def test_long_filename_quarantine_name_is_bounded(tmp_path: Path, name: str) -> None:
    root = tmp_path / "up"
    root.mkdir()
    q = tmp_path / "q"
    watcher, _, _ = _watcher(root, quarantine=q)
    watcher.poll_once()
    targets = []
    for n in range(3):
        _touch(root / name, HIGH_JPEG, 1_000_000_000 + n)
        watcher.poll_once()
        events = watcher.poll_once()
        assert [e.action for e in events] == ["quarantined"], events
        target = events[0].quarantine_path
        assert target is not None
        targets.append(target)
        assert target.read_bytes() == HIGH_JPEG
        sidecar = target.with_name(target.name + ".litmus.json")
        assert sidecar.exists()
        assert _name_bytes(sidecar) <= 255
        assert target.name.startswith(_sha16(HIGH_JPEG) + "-")
    assert targets[1].name.endswith("-1") and targets[2].name.endswith("-2")
    assert len(set(targets)) == 3
    # The cut lands on a character boundary: the name is valid text.
    for t in targets:
        t.name.encode("utf-8")


def test_one_failing_file_does_not_stop_the_watcher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "a.png").write_bytes(CLEAN_PNG)
    (tmp_path / "b.png").write_bytes(CLEAN_PNG)
    real_handle = Watcher._handle

    def flaky(self: Watcher, path: Path, sig: tuple[int, int]) -> WatchEvent | None:
        if path.name == "a.png":
            raise OSError(63, "File name too long")
        return real_handle(self, path, sig)

    monkeypatch.setattr(Watcher, "_handle", flaky)
    watcher, _, _ = _watcher(tmp_path)
    events = {e.path.name: e for e in watcher.run_once()}
    assert events["a.png"].error is not None and "too long" in events["a.png"].error
    assert events["b.png"].verdict is not None
    assert watcher.poll_once() == []  # logged once, not every poll


def test_symlink_swap_before_move_cannot_quarantine_outside_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "up"
    (root / "sub").mkdir(parents=True)
    (root / "sub" / "x.jpg").write_bytes(HIGH_JPEG)
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "x.jpg").write_bytes(HIGH_JPEG)
    q = tmp_path / "q"
    watcher, _, _ = _watcher(root, quarantine=q)
    real_read = Watcher._read
    count = [0]

    def swapping_read(self: Watcher, p: Path) -> tuple[bytes, os.stat_result]:
        result = real_read(self, p)
        count[0] += 1
        if count[0] == 2:  # the re-read just before the move
            (root / "sub").rename(root / "sub_real")
            (root / "sub").symlink_to(victim, target_is_directory=True)
        return result

    monkeypatch.setattr(Watcher, "_read", swapping_read)
    events = watcher.run_once()
    assert [e.action for e in events] == ["none"]
    assert events[0].error is not None and "not quarantined" in events[0].error
    assert (victim / "x.jpg").read_bytes() == HIGH_JPEG
    assert (root / "sub_real" / "x.jpg").read_bytes() == HIGH_JPEG
    assert list(q.iterdir()) == []


def test_file_replaced_after_hash_is_not_moved_then_rescanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "up"
    root.mkdir()
    path = root / "x.jpg"
    _touch(path, HIGH_JPEG, 1_000_000_000)
    q = tmp_path / "q"
    watcher, _, _ = _watcher(root, quarantine=q)
    real_read = Watcher._read
    count = [0]

    def swapping_read(self: Watcher, p: Path) -> tuple[bytes, os.stat_result]:
        result = real_read(self, p)
        count[0] += 1
        if count[0] == 2:  # same bytes, different inode, swapped in after hashing
            fresh = root / "fresh.tmp"
            fresh.write_bytes(HIGH_JPEG)
            os.replace(fresh, p)
        return result

    monkeypatch.setattr(Watcher, "_read", swapping_read)
    events = watcher.run_once()
    assert [e.action for e in events] == ["none"]
    assert events[0].error is not None and "will rescan" in events[0].error
    assert path.exists() and list(q.iterdir()) == []
    monkeypatch.setattr(Watcher, "_read", real_read)
    watcher.poll_once()
    later = watcher.poll_once()
    assert [e.action for e in later] == ["quarantined"]
    assert not path.exists()


def test_fifo_swapped_in_does_not_hang(tmp_path: Path) -> None:
    import threading

    fifo = tmp_path / "x.jpg"
    os.mkfifo(fifo)
    watcher = Watcher(tmp_path, sleep=lambda s: None)
    outcome: list[WatchEvent | None] = []
    worker = threading.Thread(
        target=lambda: outcome.append(watcher._handle(fifo, (0, 0))), daemon=True
    )
    worker.start()
    worker.join(timeout=2)
    if worker.is_alive():  # unblock the stuck open() before failing
        os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
        pytest.fail("reading a FIFO blocked")
    assert outcome and outcome[0] is not None
    assert outcome[0].error is not None and "not a regular file" in outcome[0].error


class _Crash:
    name = "unicode"

    def applies_to(self, artifact: object) -> bool:
        return True

    def inspect(self, artifact: object) -> Any:
        raise RuntimeError("parser exploded")


def _crashing_scanner(monkeypatch: pytest.MonkeyPatch) -> Scanner:
    real = api_mod.default_inspectors
    monkeypatch.setattr(api_mod, "default_inspectors", lambda: [*real(), _Crash()])
    return Scanner()


def test_incomplete_scan_is_left_in_place_and_logged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "up"
    root.mkdir()
    (root / "ok.png").write_bytes(CLEAN_PNG)
    q = tmp_path / "q"
    watcher, _, _ = _watcher(root, scanner=_crashing_scanner(monkeypatch), quarantine=q)
    events = watcher.run_once()
    assert [e.action for e in events] == ["incomplete"]
    assert events[0].error is not None and "scan incomplete" in events[0].error
    assert "parser exploded" in events[0].error
    assert (root / "ok.png").exists() and list(q.iterdir()) == []


def test_incomplete_scan_quarantined_only_when_opted_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "up"
    root.mkdir()
    (root / "ok.png").write_bytes(CLEAN_PNG)
    q = tmp_path / "q"
    watcher, _, _ = _watcher(
        root, scanner=_crashing_scanner(monkeypatch), quarantine=q, quarantine_incomplete=True
    )
    events = watcher.run_once()
    assert [e.action for e in events] == ["quarantined"]
    assert events[0].error is not None and "scan incomplete" in events[0].error
    assert not (root / "ok.png").exists()


def test_incomplete_but_already_high_is_still_quarantined(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "up"
    root.mkdir()
    (root / "evil.jpg").write_bytes(HIGH_JPEG)
    watcher, _, _ = _watcher(
        root, scanner=_crashing_scanner(monkeypatch), quarantine=tmp_path / "q"
    )
    events = watcher.run_once()
    assert [e.action for e in events] == ["quarantined"]


def test_cli_once_incomplete_exits_two(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = api_mod.default_inspectors
    monkeypatch.setattr(api_mod, "default_inspectors", lambda: [*real(), _Crash()])
    (tmp_path / "ok.png").write_bytes(CLEAN_PNG)
    result = _cli(str(tmp_path), "--once", "--json")
    assert result.exit_code == EXIT_ERROR
    row = json.loads(result.stdout)
    assert row["action"] == "incomplete"
    assert row["complete"] is False
    assert "parser exploded" in row["incomplete_reasons"][0]
    assert "scan incomplete" in result.stderr
