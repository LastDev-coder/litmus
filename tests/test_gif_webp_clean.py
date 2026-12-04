"""GIF and WebP metadata cleaning, and the proof that the image did not change."""

from __future__ import annotations

import struct
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from litmus.artifact import load_bytes
from litmus.image_structure import (
    MAX_GIF_STEPS,
    MAX_WEBP_CHUNKS,
    GifBlock,
    GifWalk,
    RiffChunk,
    WebpWalk,
    iter_gif_blocks,
    iter_webp_chunks,
    webp_layout,
)
from litmus.inspectors import FileMetadataInspector, ImageThreatInspector
from litmus.model import Report, TransformationReport
from litmus.pipeline import TransformOptions, analyze, inspect, transform
from litmus.transform.file_strip import (
    GIF_LIMIT_REFUSAL,
    WEBP_LIMIT_REFUSAL,
    strip_gif_metadata,
    strip_webp_metadata,
)
from litmus.validate.binary import validate_image_strip
from test_image_formats import (
    NETSCAPE_LOOP,
    PHP,
    build_animated_webp,
    build_bmp,
    build_gif,
    build_webp,
    build_zip,
    gif_application,
    gif_comment,
    riff_chunk,
)

ORIENTATION_REFUSAL = (
    "the photo's EXIF orientation tag rotates or flips it on screen; removing the tag would "
    "change how it displays, so nothing was changed"
)
PROOF = {"image_parses_after": True, "pixel_data_identical": True}


def _clean(data: bytes, name: str) -> tuple[Report, bytes]:
    return analyze(load_bytes(data, path=Path(name)), options=TransformOptions())


def _checks(report: Report) -> dict[str, bool | None]:
    return {c.name: c.passed for c in report.validation.checks}


def _threats(data: bytes, name: str) -> list[str]:
    report = inspect(load_bytes(data, path=Path(name)))
    return [f.category for f in report.findings if f.detector == "image_threats"]


def _tiff_with_orientation(value: int) -> bytes:
    ifd = struct.pack(">H", 1) + struct.pack(">HHI", 0x0112, 3, 1) + struct.pack(">HH", value, 0)
    return b"MM" + struct.pack(">HI", 42, 8) + ifd + struct.pack(">I", 0)


# --- GIF ------------------------------------------------------------------------------


def _metadata_gif(trailing: bytes = b"") -> bytes:
    return build_gif(
        gif_comment(b"made with " + PHP),
        NETSCAPE_LOOP,
        gif_application(b"XMP DataXMP", b"<x:xmpmeta>secret</x:xmpmeta>"),
        frames=3,
        trailing=trailing,
    )


def test_gif_metadata_and_payload_are_removed_with_proof() -> None:
    zipped = build_zip()
    report, out = _clean(_metadata_gif(build_zip()), "x.gif")
    assert report.transformation.accepted is True
    assert out == build_gif(NETSCAPE_LOOP, frames=3)
    op = report.transformation.operations[0]
    assert op.operation == "strip_image_metadata"
    assert op.details["container"] == "gif"
    assert op.details["removed"] == [
        "comment extension",
        "application extension XMP DataXMP",
        f"trailing data ({len(zipped)} bytes)",
    ]
    assert _checks(report) == PROOF
    assert _threats(out, "x.gif") == []


def test_gif_frames_and_loop_extension_are_byte_identical() -> None:
    original = _metadata_gif()
    out, _, _, _ = strip_gif_metadata(original)
    kept = [b for b in iter_gif_blocks(original) if not b.is_metadata]
    assert [original[b.start : b.end] for b in kept] == [
        out[b.start : b.end] for b in iter_gif_blocks(out)
    ]
    assert out.count(b"NETSCAPE2.0") == 1


def test_gif_display_extensions_are_kept() -> None:
    plain_text = b"\x21\x01\x0c" + b"\x00" * 12 + b"\x04text\x00"
    icc = gif_application(b"ICCRGBG1012", b"\x00\x00\x02\x0cprofile")
    original = build_gif(icc, plain_text, gif_comment(b"note"))
    out, removed, _, _ = strip_gif_metadata(original)
    assert out == build_gif(icc, plain_text)
    assert removed == ["comment extension"]


def test_gif_repeated_blocks_are_counted() -> None:
    _, removed, _, _ = strip_gif_metadata(build_gif(gif_comment(b"a"), gif_comment(b"b")))
    assert removed == ["comment extension (x2)"]


def test_gif_without_metadata_is_unchanged() -> None:
    original = build_gif(NETSCAPE_LOOP, frames=2)
    report, out = _clean(original, "x.gif")
    assert report.transformation.accepted is True
    assert out == original
    assert report.transformation.operations[0].applied is False


def test_truncated_gif_clean_is_rejected() -> None:
    original = _metadata_gif()[:-1]
    report, out = _clean(original, "x.gif")
    assert report.transformation.accepted is False
    assert "image_parses_after" in (report.transformation.rejected_reason or "")
    assert out == original


@pytest.mark.parametrize(
    "tamper",
    [
        lambda b: b.replace(b"\x02\x02\x44\x01\x00", b"\x02\x02\x45\x01\x00", 1),  # LZW data
        lambda b: b.replace(NETSCAPE_LOOP, b""),  # loop count dropped
        lambda b: b.replace(b"\x21\xf9\x04\x00\x0a", b"\x21\xf9\x04\x00\x0b", 1),  # frame delay
        lambda b: b.replace(b"\xff\xff\xff", b"\xff\x00\xff", 1),  # colour table
        lambda b: b[:-1],  # trailer gone
    ],
)
def test_tampered_gif_output_is_rejected(tamper: Callable[[bytes], bytes]) -> None:
    original = _metadata_gif()
    out, _, _, _ = strip_gif_metadata(original)
    bad = tamper(out)
    assert bad != out
    assert validate_image_strip(original, bad).all_passed is False


def test_gif_clean_is_deterministic() -> None:
    data = _metadata_gif(b"PK\x03\x04x")
    assert _clean(data, "x.gif")[1] == _clean(data, "x.gif")[1]


# --- WebP -------------------------------------------------------------------------------


def _metadata_webp(trailing: bytes = b"") -> bytes:
    return build_webp(
        exif=_tiff_with_orientation(1),
        xmp=b"<x:xmpmeta>" + PHP + b"</x:xmpmeta>",
        icc=b"icc-profile",
        trailing=trailing,
    )


def test_webp_metadata_and_payload_are_removed_with_proof() -> None:
    zipped = build_zip()
    report, out = _clean(_metadata_webp(zipped), "x.webp")
    assert report.transformation.accepted is True
    op = report.transformation.operations[0]
    assert op.details["container"] == "webp"
    assert op.details["removed"] == ["EXIF", "XMP", f"trailing data ({len(zipped)} bytes)"]
    assert _checks(report) == PROOF
    # Equal to the same file built without EXIF/XMP: ICC kept, flags cleared.
    assert out == build_webp(icc=b"icc-profile")
    assert [c.fourcc for c in iter_webp_chunks(out)] == [b"VP8X", b"ICCP", b"VP8L"]
    assert out[20] == 0x20  # VP8X flags: ICC only
    assert webp_layout(out).end == len(out)
    assert _threats(out, "x.webp") == []


def test_webp_image_chunks_are_byte_identical() -> None:
    original = _metadata_webp()
    out, _, _, _ = strip_webp_metadata(original)

    def image_chunks(data: bytes) -> list[bytes]:
        keep = (b"VP8L", b"ICCP")
        return [data[c.start : c.data_end] for c in iter_webp_chunks(data) if c.fourcc in keep]

    assert image_chunks(out) == image_chunks(original)


def test_animated_webp_frames_are_kept() -> None:
    animated = build_animated_webp(3)
    xmp = riff_chunk(b"XMP ", b"<x:xmpmeta/>")
    with_xmp = bytearray(animated + xmp)
    with_xmp[20] |= 0x04
    struct.pack_into("<I", with_xmp, 4, len(with_xmp) - 8)
    report, out = _clean(bytes(with_xmp), "x.webp")
    assert report.transformation.accepted is True
    assert out == animated
    assert [c.fourcc for c in iter_webp_chunks(out)].count(b"ANMF") == 3


def test_simple_webp_with_trailing_data_is_restored() -> None:
    report, out = _clean(build_webp() + PHP, "x.webp")
    assert report.transformation.accepted is True
    assert out == build_webp()


def test_webp_padding_byte_is_rewritten_as_zero() -> None:
    original = bytearray(build_webp(icc=b"odd"))  # a 3-byte chunk has one padding byte
    original[original.index(b"odd") + 3] = 0x41  # a hidden byte in that padding
    report, out = _clean(bytes(original), "x.webp")
    assert report.transformation.accepted is True
    assert out == build_webp(icc=b"odd")


@pytest.mark.parametrize("prefix", [b"", b"Exif\x00\x00"])
def test_rotated_webp_is_refused(prefix: bytes) -> None:
    data = build_webp(exif=prefix + _tiff_with_orientation(6))
    report, out = _clean(data, "x.webp")
    assert report.transformation.accepted is False
    assert report.transformation.rejected_reason == ORIENTATION_REFUSAL
    assert out == data


def test_malformed_webp_is_refused_and_not_marked_removable() -> None:
    data = _metadata_webp() + b"\x00\x00\x00\x00"
    data = data[:4] + struct.pack("<I", len(data) - 8) + data[8:]  # 4 stray bytes inside RIFF
    assert webp_layout(data).problem is not None
    report, out = _clean(data, "x.webp")
    assert report.transformation.accepted is False
    assert out == data
    findings = inspect(load_bytes(data, path=Path("x.webp"))).findings
    embedded = [f for f in findings if f.category == "embedded_file_signature"]
    assert embedded and embedded[0].removable_by == []


@pytest.mark.parametrize(
    "tamper",
    [
        lambda b: b.replace(b"\x00\x10\x07", b"\x00\x10\x08"),  # bitstream byte
        lambda b: b[:24] + b"\x05" + b[25:],  # VP8X canvas width
        lambda b: b[:20] + bytes([b[20] | 0x10]) + b[21:],  # alpha flag set
        lambda b: b.replace(b"icc-profile", b"icc-PROFILE"),  # colour profile
        lambda b: b[:-2],  # truncated
    ],
)
def test_tampered_webp_output_is_rejected(tamper: Callable[[bytes], bytes]) -> None:
    original = _metadata_webp()
    out, _, _, _ = strip_webp_metadata(original)
    bad = tamper(out)
    assert bad != out
    assert validate_image_strip(original, bad).all_passed is False


def test_webp_clean_is_deterministic() -> None:
    data = _metadata_webp(b"PK\x03\x04x")
    assert _clean(data, "x.webp")[1] == _clean(data, "x.webp")[1]


# --- other formats stay inspect-only ------------------------------------------------------


def test_inspect_only_formats_are_refused_with_the_supported_list() -> None:
    report, out = _clean(build_bmp(trailing=PHP), "x.bmp")
    assert report.transformation.accepted is False
    assert report.transformation.rejected_reason == (
        "unsupported binary type; metadata stripping is implemented for PNG, JPEG, GIF "
        "and WebP only"
    )
    assert out == build_bmp(trailing=PHP)


# --- review fixes: walk budgets, one walk per pass, loop extensions in any form ----------


def _scan_and_clean(
    data: bytes, name: str, repeat: int = 1
) -> tuple[list[str], TransformationReport, float, float]:
    """Findings, transformation, and the best scan and clean time of ``repeat`` runs."""
    artifact = load_bytes(data, path=Path(name))
    scans, cleans = [], []
    for _ in range(repeat):
        start = time.perf_counter()
        found = [f.category for f in ImageThreatInspector().inspect(artifact).findings]
        FileMetadataInspector().inspect(artifact)
        scans.append(time.perf_counter() - start)
        start = time.perf_counter()
        report, _, _ = transform(artifact, TransformOptions())
        cleans.append(time.perf_counter() - start)
    return found, report, min(scans), min(cleans)


def _one_byte_sub_blocks(count: int) -> bytes:
    return build_gif(b"\x21\xfe" + b"\x01A" * count + b"\x00")


def test_gif_over_the_step_budget_is_limited_and_refused() -> None:
    found, report, scan, clean = _scan_and_clean(_one_byte_sub_blocks(MAX_GIF_STEPS), "x.gif")
    assert found == ["scan_limited"]
    assert report.accepted is False
    assert report.rejected_reason == GIF_LIMIT_REFUSAL
    # A 32 MiB file of 1-byte sub-blocks stops at the same budget.
    found, _, scan, clean = _scan_and_clean(_one_byte_sub_blocks(16 * 1024 * 1024), "x.gif")
    assert found == ["scan_limited"]
    assert scan < 2.0 and clean < 4.0, (scan, clean)


def test_gif_just_under_the_budget_scales_linearly() -> None:
    _, small_report, small_scan, small_clean = _scan_and_clean(
        build_gif(b"\x21\xfe\x00" * 60_000), "x.gif", repeat=3
    )
    _, report, scan, clean = _scan_and_clean(
        build_gif(b"\x21\xfe\x00" * 240_000), "x.gif", repeat=3
    )
    assert small_report.accepted is True
    assert report.accepted is True
    assert scan <= 5 * small_scan + 0.05 and clean <= 5 * small_clean + 0.05
    assert scan < 2.0 and clean < 4.0, (scan, clean)


def _webp_with_chunks(count: int) -> bytes:
    body = bytearray(build_webp())
    body += b"JUNK\x00\x00\x00\x00" * count
    struct.pack_into("<I", body, 4, len(body) - 8)
    return bytes(body)


def test_webp_over_the_chunk_budget_is_limited_and_refused() -> None:
    found, report, scan, clean = _scan_and_clean(_webp_with_chunks(MAX_WEBP_CHUNKS), "x.webp")
    assert found == ["scan_limited"]
    assert report.rejected_reason == WEBP_LIMIT_REFUSAL
    found, report, scan, clean = _scan_and_clean(_webp_with_chunks(4 * 1024 * 1024), "x.webp")
    assert found == ["scan_limited"]
    assert scan < 2.0 and clean < 4.0, (scan, clean)
    _, report, _, _ = _scan_and_clean(_webp_with_chunks(MAX_WEBP_CHUNKS - 2), "x.webp")
    assert report.accepted is True


def test_each_pass_walks_the_file_once(monkeypatch: pytest.MonkeyPatch) -> None:
    walks = {"gif": 0, "webp": 0}
    gif_iter, webp_iter = GifWalk.__iter__, WebpWalk.__iter__

    def count_gif(self: GifWalk) -> Iterator[GifBlock]:
        walks["gif"] += 1
        return gif_iter(self)

    def count_webp(self: WebpWalk) -> Iterator[RiffChunk]:
        walks["webp"] += 1
        return webp_iter(self)

    monkeypatch.setattr(GifWalk, "__iter__", count_gif)
    monkeypatch.setattr(WebpWalk, "__iter__", count_webp)
    for kind, data, name, clean_walks in [
        ("gif", _metadata_gif(), "x.gif", 3),  # strip, proof of input, proof of output
        ("webp", _metadata_webp(), "x.webp", 4),  # + the EXIF orientation check
    ]:
        artifact = load_bytes(data, path=Path(name))
        for inspector in (ImageThreatInspector(), FileMetadataInspector()):
            walks[kind] = 0
            inspector.inspect(artifact)
            assert walks[kind] == 1, (kind, inspector)
        walks[kind] = 0
        assert transform(artifact, TransformOptions())[0].accepted is True
        assert walks[kind] == clean_walks, kind


@pytest.mark.parametrize(
    "extension",
    [
        b"\x21\xff\x0cNETSCAPE2.0\x00\x03\x01\x00\x00\x00",  # 12-byte first sub-block
        b"\x21\xff\x08NETSCAPE\x03\x01\x00\x00\x00",  # identifier without version
        b"\x21\xff\x0bNETSCAPE2.1\x03\x01\x00\x00\x00",  # another version
        b"\x21\xff\x0bANIMEXTS1.0\x03\x01\x00\x00\x00",
        b"\x21\xff\x05XMP D\x03abc\x00",  # unusual first sub-block: unsure, so kept
    ],
)
def test_loop_and_unusual_application_extensions_are_kept(extension: bytes) -> None:
    original = build_gif(extension, frames=2)
    report, out = _clean(original, "x.gif")
    assert report.transformation.accepted is True
    assert out == original
