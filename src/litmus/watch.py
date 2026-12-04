"""Poll a directory and scan files once they stop changing.

Stdlib only, no file-system notification APIs: every ``interval`` seconds the
tree is listed and each regular file's ``(size, mtime_ns)`` is recorded. A file
is scanned when it is new or changed *and* that pair is identical on two
consecutive polls (a still-uploading file keeps changing, so it waits). It is
scanned again only when it changes again.

Symlinks are never followed, build/VCS directories are skipped (the same rules
as :func:`litmus.artifact.walk`), and a quarantine directory inside the watched
tree is skipped.

Quarantine moves a file; nothing is ever deleted. Before the move the file is
read again and its SHA-256 compared with the scanned bytes; if it changed, the
new bytes are scanned instead of moving a file that was never checked. The move
is refused (and the file rescanned later) unless every path component below the
watched root is a real directory, the file's parent resolves inside the root,
and the file is the same inode that was hashed. Where the platform supports it
(macOS, Linux), the rename itself goes through directory descriptors opened
with ``O_NOFOLLOW``, so a directory swapped for a symlink cannot redirect it.

A scan that is incomplete (a requested signature engine did not run, or an
inspector crashed) is never treated as clean: it is reported with action
``incomplete`` and left in place unless ``quarantine_incomplete`` is set.
"""

from __future__ import annotations

import errno
import hashlib
import os
import shutil
import stat
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .api import Scanner, UploadVerdict
from .artifact import MAX_DEFAULT_BYTES, SKIP_DIRS
from .model import ThreatLevel
from .security import at_least

#: How often a file may change between scan and quarantine before we give up
#: for this poll and wait for it to settle.
_MAX_RESCANS = 3

#: Longest file name (bytes) most file systems accept.
_NAME_MAX = 255
_SIDECAR_SUFFIX = ".litmus.json"

_READ_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)  # a FIFO swapped in must not block open()
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_BINARY", 0)
)
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
#: Rename through directory descriptors where the platform supports it.
_HAVE_DIR_FD = (
    hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_DIRECTORY")
    and {os.open, os.rename, os.stat, os.unlink} <= os.supports_dir_fd
)

Signature = tuple[int, int]


class WatchError(Exception):
    """A configuration error, raised before any file is scanned."""


class _Refused(Exception):
    """The file cannot be moved safely right now; leave it and rescan later."""


@dataclass(frozen=True)
class WatchEvent:
    """One scanned file, or one file that could not be scanned (``error`` set)."""

    path: Path
    verdict: UploadVerdict | None = None
    action: str = "none"  # "none" | "quarantined" | "incomplete"
    quarantine_path: Path | None = None
    error: str | None = None


class Watcher:
    def __init__(
        self,
        root: Path,
        *,
        scanner: Scanner | None = None,
        quarantine: Path | None = None,
        quarantine_level: ThreatLevel = ThreatLevel.HIGH,
        quarantine_incomplete: bool = False,
        scan_existing: bool = True,
        interval: float = 2.0,
        sleep: Callable[[float], None] = time.sleep,
        on_event: Callable[[WatchEvent], None] | None = None,
        max_bytes: int = MAX_DEFAULT_BYTES,
    ) -> None:
        if not root.is_dir():
            raise WatchError(f"not a directory: {root}")
        if interval <= 0:
            raise WatchError("--interval must be greater than 0")
        self.root = root
        self._root_real = root.resolve()
        self.scanner = scanner if scanner is not None else Scanner()
        self.quarantine_level = quarantine_level
        self.quarantine_incomplete = quarantine_incomplete
        self.interval = interval
        self._sleep = sleep
        self._on_event = on_event
        self._max_bytes = max_bytes
        self._scan_existing = scan_existing
        self._first_poll = True
        #: Signature seen on the previous poll for files not yet handled at it.
        self._pending: dict[Path, Signature] = {}
        #: Signature at which a file was last handled (scanned or reported).
        self._handled: dict[Path, Signature] = {}
        self.quarantine = self._prepare_quarantine(quarantine) if quarantine else None
        self._quarantine_real = self.quarantine.resolve() if self.quarantine else None

    # -- configuration -------------------------------------------------------

    def _prepare_quarantine(self, quarantine: Path) -> Path:
        if quarantine.is_symlink():
            raise WatchError(f"quarantine directory must not be a symlink: {quarantine}")
        if quarantine.exists() and not quarantine.is_dir():
            raise WatchError(f"quarantine path is not a directory: {quarantine}")
        if quarantine.resolve() == self._root_real:
            raise WatchError("quarantine directory must differ from the watched directory")
        try:
            quarantine.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as exc:
            raise WatchError(f"cannot create quarantine directory {quarantine}: {exc}") from exc
        return quarantine

    # -- polling -------------------------------------------------------------

    def _list(self) -> dict[Path, Signature]:
        """Regular files under root with their (size, mtime_ns); never follows symlinks."""
        found: dict[Path, Signature] = {}
        stack = [self.root]
        while stack:
            current = stack.pop()
            try:
                with os.scandir(current) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError:
                continue
            for entry in entries:
                try:
                    if entry.is_symlink():
                        continue
                    path = Path(entry.path)
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name in SKIP_DIRS or self._is_quarantine(path):
                            continue
                        stack.append(path)
                    elif entry.is_file(follow_symlinks=False):
                        st = entry.stat(follow_symlinks=False)
                        found[path] = (st.st_size, st.st_mtime_ns)
                except OSError:
                    continue
        return found

    def _is_quarantine(self, path: Path) -> bool:
        return self._quarantine_real is not None and path.resolve() == self._quarantine_real

    def poll_once(self) -> list[WatchEvent]:
        """List the tree once; scan every file whose signature held since the last poll."""
        current = self._list()
        events: list[WatchEvent] = []
        if self._first_poll:
            self._first_poll = False
            if not self._scan_existing:
                self._handled.update(current)
        for gone in set(self._pending) - set(current):
            del self._pending[gone]
        for gone in set(self._handled) - set(current):
            del self._handled[gone]

        for path, sig in sorted(current.items()):
            if self._handled.get(path) == sig:
                continue
            if self._pending.get(path) != sig:
                self._pending[path] = sig  # new or still changing: wait one poll
                continue
            del self._pending[path]
            try:
                event = self._handle(path, sig)
            except Exception as exc:  # noqa: BLE001 - one bad file must not stop the watcher
                self._handled[path] = sig
                event = WatchEvent(path=path, error=f"unexpected error: {exc}")
            if event is None:
                continue
            events.append(event)
            if self._on_event is not None:
                self._on_event(event)
        return events

    def run_once(self) -> list[WatchEvent]:
        """Two polls ``interval`` apart: enough to scan every file that is not changing."""
        events = self.poll_once()
        self._sleep(self.interval)
        return events + self.poll_once()

    def run_forever(self) -> None:
        """Poll until interrupted (KeyboardInterrupt propagates to the caller)."""
        while True:
            self.poll_once()
            self._sleep(self.interval)

    # -- per-file handling ---------------------------------------------------

    def _read(self, path: Path) -> tuple[bytes, os.stat_result]:
        """Read a regular file; never follows a final symlink or blocks on a FIFO.

        Returns the bytes and the ``fstat`` of the descriptor they came from.
        """
        fd = os.open(path, _READ_FLAGS)
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise OSError(f"{path} is not a regular file")
            data = fh.read(self._max_bytes + 1)
        if len(data) > self._max_bytes:
            raise OSError(f"{path} is above the {self._max_bytes} byte limit")
        return data, st

    def _handle(self, path: Path, sig: Signature) -> WatchEvent | None:
        if sig[0] > self._max_bytes:
            self._handled[path] = sig
            return WatchEvent(
                path=path,
                error=f"{sig[0]} bytes, above the {self._max_bytes} byte limit; not scanned",
            )
        try:
            data, _ = self._read(path)
        except FileNotFoundError:
            return None  # removed since listing; nothing to report
        except OSError as exc:
            self._handled[path] = sig
            return WatchEvent(path=path, error=f"cannot read: {exc}")

        for _ in range(_MAX_RESCANS):
            verdict = self.scanner.scan_upload(data, str(path), block_at=self.quarantine_level)
            incomplete = (
                None
                if verdict.complete
                else f"scan incomplete: {'; '.join(verdict.incomplete_reasons)}"
            )
            # A file already at the level is moved even if an engine was missing:
            # more checks could only raise its level.
            move = self.quarantine is not None and (
                at_least(verdict.threat_level, self.quarantine_level)
                or (incomplete is not None and self.quarantine_incomplete)
            )
            if not move:
                self._handled[path] = sig
                if incomplete is not None:
                    return WatchEvent(
                        path=path,
                        verdict=verdict,
                        action="incomplete",
                        error=f"{incomplete}; left in place",
                    )
                return WatchEvent(path=path, verdict=verdict)
            try:
                current, st = self._read(path)
            except FileNotFoundError:
                return WatchEvent(path=path, verdict=verdict, error="removed before quarantine")
            except OSError as exc:
                self._handled[path] = sig
                return WatchEvent(path=path, verdict=verdict, error=f"cannot re-read: {exc}")
            if hashlib.sha256(current).hexdigest() == verdict.report.artifact.sha256:
                return self._quarantine_file(path, sig, verdict, current, st, incomplete)
            data = current  # changed since the scan: scan the new bytes instead
        # Still changing: leave it unhandled so a later poll picks it up once stable.
        return WatchEvent(
            path=path, error="file kept changing between scan and quarantine; will retry"
        )

    def _free_target(self, sha16: str, name: str) -> Path:
        assert self.quarantine is not None
        n = 0
        while True:
            target = self.quarantine / _target_name(sha16, name, n)
            if not target.exists() and not _sidecar(target).exists():
                return target
            n += 1

    def _quarantine_file(
        self,
        path: Path,
        sig: Signature,
        verdict: UploadVerdict,
        data: bytes,
        hashed: os.stat_result,
        incomplete: str | None,
    ) -> WatchEvent:
        try:
            target = self._free_target(verdict.report.artifact.sha256[:16], path.name)
            self._check_in_tree(path, hashed)
            self._move(path, target, hashed, data)
        except _Refused as exc:
            # Not handled: the next polls see it again and rescan once it is stable.
            return WatchEvent(
                path=path, verdict=verdict, error=f"not quarantined: {exc}; will rescan"
            )
        except OSError as exc:
            self._handled[path] = sig
            return WatchEvent(path=path, verdict=verdict, error=f"quarantine move failed: {exc}")
        self._handled.pop(path, None)
        errors = [incomplete] if incomplete else []
        try:
            fd = os.open(_sidecar(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(verdict.report.model_dump_json(indent=2))
        except OSError as exc:
            errors.append(f"moved, but the report sidecar could not be written: {exc}")
        return WatchEvent(
            path=path,
            verdict=verdict,
            action="quarantined",
            quarantine_path=target,
            error="; ".join(errors) or None,
        )

    def _check_in_tree(self, path: Path, hashed: os.stat_result) -> None:
        """Refuse unless ``path`` is still the hashed regular file, inside the root."""
        try:
            rel = path.relative_to(self.root)
        except ValueError:
            raise _Refused("outside the watched directory") from None
        current = self.root
        st: os.stat_result | None = None
        try:
            for i, part in enumerate(rel.parts):
                current = current / part
                st = os.lstat(current)
                if stat.S_ISLNK(st.st_mode):
                    raise _Refused(f"{current} is now a symlink")
                if i < len(rel.parts) - 1 and not stat.S_ISDIR(st.st_mode):
                    raise _Refused(f"{current} is not a directory")
            if not path.parent.resolve().is_relative_to(self._root_real):
                raise _Refused("its directory now resolves outside the watched directory")
        except OSError as exc:
            raise _Refused(f"cannot verify its path: {exc}") from None
        if st is None or not stat.S_ISREG(st.st_mode):
            raise _Refused("not a regular file")
        if (st.st_dev, st.st_ino) != (hashed.st_dev, hashed.st_ino):
            raise _Refused("the file was replaced after it was hashed")

    def _open_parent(self, rel: Path) -> int:
        """Descriptor of the file's directory, opened one component at a time, no symlinks."""
        fd = os.open(self.root, _DIR_FLAGS)
        try:
            for part in rel.parts[:-1]:
                try:
                    child = os.open(part, _DIR_FLAGS | os.O_NOFOLLOW, dir_fd=fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.ENOENT):
                        raise _Refused(f"{part} is no longer a real directory") from None
                    raise
                os.close(fd)
                fd = child
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _move(self, path: Path, target: Path, hashed: os.stat_result, data: bytes) -> None:
        if not _HAVE_DIR_FD:  # pragma: no cover - Windows: path checks only
            try:
                os.replace(path, target)
            except OSError as exc:
                if exc.errno != errno.EXDEV:
                    raise
                shutil.move(str(path), str(target))
            return
        name = path.name
        parent = self._open_parent(path.relative_to(self.root))
        try:
            _same_file_or_refuse(name, parent, hashed)
            try:
                os.rename(name, target, src_dir_fd=parent)
            except OSError as exc:
                if exc.errno != errno.EXDEV:
                    raise
                # Other file system: write the hashed bytes, then remove the source
                # entry only if it is still the file we hashed.
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                    fh.flush()
                    os.fsync(fh.fileno())
                _same_file_or_refuse(name, parent, hashed)
                os.unlink(name, dir_fd=parent)
        finally:
            os.close(parent)


def _same_file_or_refuse(name: str, dir_fd: int, hashed: os.stat_result) -> None:
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except OSError as exc:
        raise _Refused(f"cannot verify the file: {exc}") from None
    if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (hashed.st_dev, hashed.st_ino):
        raise _Refused("the file was replaced after it was hashed")


def _target_name(sha16: str, name: str, n: int) -> str:
    """``<sha16>-<name>[-n]``, cut so the sidecar name fits in 255 bytes."""
    suffix = f"-{n}" if n else ""
    budget = _NAME_MAX - len(sha16) - 1 - len(suffix) - len(_SIDECAR_SUFFIX)
    while name and len(os.fsencode(name)) > budget:
        name = name[:-1]  # drop whole characters, never part of one
    return f"{sha16}-{name}{suffix}"


def _sidecar(target: Path) -> Path:
    return target.with_name(target.name + _SIDECAR_SUFFIX)


def at_or_above(events: list[WatchEvent], threshold: ThreatLevel) -> bool:
    return any(
        e.verdict is not None and at_least(e.verdict.threat_level, threshold) for e in events
    )


__all__ = ["WatchError", "WatchEvent", "Watcher", "at_or_above"]
